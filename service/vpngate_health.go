package service

// VPN Gate exit health: waiting for tunnels, probing them, and rebuilding
// the ones the kernel will not revive on its own.
//
// Why this exists (the "sometimes the test passes, then no web page
// loads" failure): an openvpn-client endpoint dials eagerly at core
// start, but until its handshake and tunnel configuration finish every
// dial through it fails immediately with "endpoint is not ready yet" --
// the kernel never waits. The panel used to dial straight away, so a
// node test raced the handshake and surfaced that error verbatim, and
// routed traffic did the same. Worse, a terminal failure (AUTH_FAILED
// under the default auth-retry none, a certificate or cipher error)
// stops the sing-openvpn supervisor permanently: the endpoint stays
// not-ready, logging one line per routed connection, until the core
// restarts. Retryable failures do reconnect with backoff inside the
// kernel, but nothing reported whether a pinned exit was connecting,
// ready, or dead.
//
// So: tests wait for readiness (bounded, cancellable) before dialling
// and classify the outcome; every materialised node -- the manual pick,
// the auto group's members, per-client pins -- is prewarmed after
// materialisation and watched by a background monitor that probes the
// real exit IP, and rebuilds a terminally failed (or long-stuck)
// endpoint in place with backoff instead of leaving it dead. The state
// is reported on getVpnGatePool's nodes and getClientExits so the
// operator can see which exit is actually usable.

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/alireza0/s-ui/core"
	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
	"github.com/alireza0/s-ui/logger"
)

// VpnGateHealth is one node's exit health, as reported on each
// getVpnGatePool node and each getClientExits pin. State is
// "connecting" (handshake/reconnect in progress), "ready" (tunnel up
// and the exit IP probe passed), "failed" (terminal error, stuck
// connecting, tunnel up but egress probe failing, or a batch probe
// that did not pass) or "unknown" (never probed, or the core is not
// running and no cached probe exists). Category classifies the last
// completed probe: "ok", "timeout", "auth_failed", "unreachable" or
// "error" (empty while connecting/unknown). LastCheck is the RFC3339
// time of the last completed probe, empty when none ran. Stale marks a
// cached probe older than twice the configured probe interval: the
// state is the last measured one, not a current promise.
type VpnGateHealth struct {
	State     string `json:"state"`
	Category  string `json:"category"`
	ExitIP    string `json:"exit_ip"`
	LatencyMs int    `json:"latency_ms"`
	LastCheck string `json:"last_check"`
	Error     string `json:"error"`
	Stale     bool   `json:"stale"`
	// PendingFailures is the debounce count on a ready cached row:
	// failed probes recorded against it that have not (yet) degraded
	// it to failed. Zero for live health and clean rows.
	PendingFailures int `json:"pending_failures,omitempty"`
	// ConnectingSince is the unix second the current connecting
	// episode began, 0 when the tunnel is not connecting. It stays
	// set after the connecting timeout judges the node dead (the
	// kernel is still retrying) until the tunnel comes up, fails
	// terminally, is rebuilt, or the pin switches away.
	ConnectingSince int64 `json:"connecting_since"`
	// FailoverDeadline is the unix second a still-connecting pinned
	// node is judged dead and same-country failover is attempted
	// (ConnectingSince + vpnGateConnectingTimeout), 0 when not
	// connecting. The UI shows the wait from these two fields.
	FailoverDeadline int64 `json:"failover_deadline"`
	// FailoverError is why the last failover attempt for a dead
	// pinned node did not move it (no candidate, switch too soon,
	// core restart failed...), empty when no attempt failed. The
	// monitor retries on the failover cooldown; the UI shows this
	// instead of an indefinite "waiting to switch".
	FailoverError string `json:"failover_error,omitempty"`
}

const (
	VpnGateHealthConnecting = "connecting"
	VpnGateHealthReady      = "ready"
	VpnGateHealthFailed     = "failed"
	VpnGateHealthUnknown    = "unknown"
)

// Test result categories for testVpnGateNodes / testVpnGate.
const (
	VpnGateTestOK          = "ok"
	VpnGateTestTimeout     = "timeout"     // still connecting at the wait deadline
	VpnGateTestAuthFailed  = "auth_failed" // authentication or handshake failure
	VpnGateTestUnreachable = "unreachable" // node/network did not answer
	VpnGateTestError       = "error"       // anything else (core down, not materialised, ...)
)

const (
	// vpnGateReadyWait bounds how long a node test waits for the tunnel
	// before dialling. It must outlast the supervisor's auth_retry
	// nointeract backoff, which can reach 60s between attempts: the
	// old 45s expired inside that gap, so whole waves of batch-probe
	// nodes timed out together at exactly 45s even when the next
	// retry would have connected. 90s covers a full backoff plus a
	// handshake. A single-node test therefore waits up to ~105s with
	// the exit dial; the UI shows it as an in-progress test.
	vpnGateReadyWait = 90 * time.Second
	// vpnGateProbeTimeout bounds the exit-IP dial once the tunnel is up.
	vpnGateProbeTimeout = 15 * time.Second
	// The monitor re-reads endpoint state on this cadence; a ready node
	// is re-probed at most every vpnGateReprobeInterval so the echo
	// service is not hammered through every tunnel.
	vpnGateMonitorInterval = 10 * time.Second
	vpnGateReprobeInterval = 90 * time.Second
	// vpnGateConnectingTimeout judges a pinned (per-client or manual)
	// node dead when it has been connecting this long without the
	// tunnel coming up. auth_retry nointeract backs off up to 60s
	// between attempts and never reports a terminal error, so a
	// dead volunteer server sits in "connecting" forever: 120s
	// gives one full backoff plus a handshake, then the pin fails
	// over to a usable same-country node instead of waiting for
	// three stuck episodes across rebuilds (~13 minutes, and a
	// restart resetting the timer could postpone it indefinitely).
	// A freshly bound/restarted/switched-to node gets the same
	// 120s as its grace period before it can be judged dead.
	vpnGateConnectingTimeout = 120 * time.Second
	// vpnGateConnectingTimeoutStandby is the connecting judgement
	// for a pinned exit: thirty seconds, whether or not a warmed
	// standby is ready. The standby only makes the replacement
	// faster; making the judgement wait for it meant a standby
	// that never warmed (batch probe running, candidate churn)
	// silently restored the full 120s wait. A usable same-country
	// node from the probe cache is replacement enough.
	vpnGateConnectingTimeoutStandby = 30 * time.Second
	// vpnGateFastProbeTimeout bounds the assigned-exit exit-IP
	// probe: pinned exits are probed every monitor tick, and a
	// probe that cannot answer in this long through a live tunnel
	// is a failure observation (two in a row judge death).
	vpnGateFastProbeTimeout  = 8 * time.Second
	vpnGateConnectingRebuild = 5 * time.Minute
	vpnGateProbeFailRebuild  = 3
)

// vpnGateCoreProbe is the slice of the running core the health code
// drives, so tests can substitute a fake tunnel instead of a real one.
type vpnGateCoreProbe interface {
	IsRunning() bool
	OpenVPNEndpointStatus(tag string) core.EndpointStatus
	WaitEndpointReady(ctx context.Context, tag string, timeout time.Duration) (core.EndpointStatus, error)
	CheckExitIPContext(ctx context.Context, tag string, timeout time.Duration) core.ExitIPResult
	DialThroughTag(ctx context.Context, tag, network, host string, port int, timeout time.Duration) (net.Conn, error)
	RemoveEndpoint(tag string) error
	AddEndpoint(config []byte) error
	ReplaceOutbound(oldTag string, config []byte) error
}

// vpnGateProbeOverride replaces the running core in tests.
var vpnGateProbeOverride vpnGateCoreProbe

func vpnGateCore() vpnGateCoreProbe {
	if vpnGateProbeOverride != nil {
		return vpnGateProbeOverride
	}
	if corePtr == nil {
		return nil
	}
	return corePtr
}

// --- registry ---------------------------------------------------------------

type vpnGateHealthEntry struct {
	health          VpnGateHealth
	failures        int
	nextRebuild     time.Time
	connectingSince time.Time
	probing         bool
	// Death tracking for same-country failover
	// (service/vpngate_failover.go): a pinned node is judged dead
	// after two consecutive failed observations, or when it fails
	// terminally again after a rebuild -- one transient AUTH_FAILED
	// from a full volunteer server must not move an employee's exit.
	// A passed exit-IP probe resets all of it; the original node
	// recovering after a switch never switches back.
	consecFailures       int
	terminalCounted      bool // this terminal episode already counted
	connectingCounted    bool // this stuck-connecting episode counted
	connectingDead       bool // connecting past the timeout: judged dead at once
	rebuiltSinceReady    bool
	terminalAfterRebuild bool
	nextFailoverAttempt  time.Time
	failoverError        string
}

// vpnGateRestarting / vpnGateRestartGeneration mark a core restart the
// panel itself caused (refresh, pin change, failover): probes in
// flight through the old core fail for the restart, not their node,
// so the monitor discards a result whose generation changed under it
// instead of counting it towards death.
var (
	vpnGateRestarting        atomic.Bool
	vpnGateRestartGeneration atomic.Uint64
)

var (
	vpnGateHealthMu    sync.Mutex
	vpnGateHealthByTag = map[string]*vpnGateHealthEntry{}
	vpnGateMonitorOnce sync.Once
	vpnGateMonitorStop = make(chan struct{})
)

// vpnGateHealthSnapshot is the health reported for tag right now. A tag
// with no entry (never materialised, or not yet checked) and a stopped
// core both report unknown rather than a stale ready.
func vpnGateHealthSnapshot(tag string) VpnGateHealth {
	unknown := VpnGateHealth{State: VpnGateHealthUnknown}
	if tag == "" {
		return unknown
	}
	probe := vpnGateCore()
	if probe == nil || !probe.IsRunning() {
		vpnGateHealthMu.Lock()
		entry := vpnGateHealthByTag[tag]
		vpnGateHealthMu.Unlock()
		if entry != nil {
			unknown.LastCheck = entry.health.LastCheck
		}
		return unknown
	}
	vpnGateHealthMu.Lock()
	entry := vpnGateHealthByTag[tag]
	if entry == nil {
		vpnGateHealthMu.Unlock()
		return unknown
	}
	health := entry.health
	connectingSince := entry.connectingSince
	health.FailoverError = entry.failoverError
	vpnGateHealthMu.Unlock()
	if !connectingSince.IsZero() {
		health.ConnectingSince = connectingSince.Unix()
		// Only a pinned exit has a failover deadline to promise:
		// an auto-group member is routed around by urltest, and
		// showing it a switch deadline nobody will honour is how
		// a row sits at "waiting to switch" forever.
		if vpnGateTagPinned(tag) {
			health.FailoverDeadline = connectingSince.
				Add(vpnGateConnectingTimeoutFor(tag)).Unix()
		}
	}
	return health
}

// resetVpnGateHealthForSwitch arms a fresh connecting episode for a
// tag a pin just switched to: the new node gets the full connecting
// timeout as grace, and no death state from the previous node behind
// the same tag (the manual pick reuses vpngate-<cc>-1) can judge it
// dead or chain another switch.
func resetVpnGateHealthForSwitch(tag string) {
	if tag == "" {
		return
	}
	entry := vpnGateHealthEntryFor(tag)
	vpnGateHealthMu.Lock()
	defer vpnGateHealthMu.Unlock()
	now := time.Now()
	entry.health = VpnGateHealth{State: VpnGateHealthConnecting,
		LastCheck: now.UTC().Format(time.RFC3339)}
	entry.connectingSince = now
	entry.failures = 0
	entry.nextRebuild = time.Time{}
	entry.consecFailures = 0
	entry.terminalCounted = false
	entry.connectingCounted = false
	entry.connectingDead = false
	entry.rebuiltSinceReady = false
	entry.terminalAfterRebuild = false
	entry.nextFailoverAttempt = time.Time{}
	entry.failoverError = ""
}

func vpnGateHealthEntryFor(tag string) *vpnGateHealthEntry {
	vpnGateHealthMu.Lock()
	defer vpnGateHealthMu.Unlock()
	entry := vpnGateHealthByTag[tag]
	if entry == nil {
		entry = &vpnGateHealthEntry{health: VpnGateHealth{State: VpnGateHealthUnknown}}
		vpnGateHealthByTag[tag] = entry
	}
	return entry
}

// recordVpnGateProbe folds one completed exit-IP probe (from a test or
// the monitor) into the registry, and into the persisted probe cache
// so the state survives a panel restart. A pass resets the death
// tracking and clears any failover alert on the pins using this tag; a
// failure is one consecutive-failure observation towards death.
func recordVpnGateProbe(tag string, exit core.ExitIPResult) {
	recordVpnGateProbeOpts(tag, exit, vpnGateRecordOptions{countDeath: true, writeCache: true})
}

// vpnGateRecordOptions separates the three side effects of recording
// a materialised node's outcome. A batch probe updates the displayed
// health only: it must not move the failover death counter (first
// attempt plus retry would count one episode twice; the monitor
// owns that counter) and must not write the probe cache (the batch
// scheduler stores the attempt itself, with its attempt text, so
// one attempt counts once towards the ready-cache debounce). A
// single-node test writes the cache as a distinct observation.
type vpnGateRecordOptions struct {
	countDeath        bool
	writeCache        bool
	countCacheFailure bool
}

func recordVpnGateProbeOpts(tag string, exit core.ExitIPResult, opts vpnGateRecordOptions) {
	entry := vpnGateHealthEntryFor(tag)
	vpnGateHealthMu.Lock()
	entry.health.LastCheck = time.Now().UTC().Format(time.RFC3339)
	entry.health.Stale = false
	if exit.OK && opts.countDeath && entry.health.ExitIP != "" &&
		entry.health.ExitIP != exit.IP {
		// The tunnel answers but from a different exit IP than
		// the one this pin was measured on: the employee's exit
		// identity moved under them, which is a failure
		// observation towards death (two in a row switch to a
		// same-country node), not a pass. The recorded IP stays
		// until a probe confirms it again or the pin switches.
		entry.health.State = VpnGateHealthFailed
		entry.health.Category = VpnGateTestError
		entry.health.LatencyMs = 0
		entry.health.Error = "出口 IP 已变化"
		entry.consecFailures++
		category := entry.health.Category
		vpnGateHealthMu.Unlock()
		if opts.writeCache {
			recordVpnGateProbeCacheForTagCounted(tag, category, "",
				0, "出口 IP 已变化", opts.countCacheFailure)
		}
		return
	}
	if exit.OK {
		entry.health.State = VpnGateHealthReady
		entry.health.Category = VpnGateTestOK
		entry.health.ExitIP = exit.IP
		entry.health.LatencyMs = int(exit.Delay)
		entry.health.Error = ""
		entry.failures = 0
		entry.nextRebuild = time.Time{}
		entry.connectingSince = time.Time{}
		entry.consecFailures = 0
		entry.terminalCounted = false
		entry.connectingCounted = false
		entry.connectingDead = false
		entry.rebuiltSinceReady = false
		entry.terminalAfterRebuild = false
		entry.nextFailoverAttempt = time.Time{}
	} else {
		entry.health.State = VpnGateHealthFailed
		entry.health.Category = classifyVpnGateFailure(exit.Error)
		entry.health.ExitIP = ""
		entry.health.LatencyMs = 0
		entry.health.Error = vpnGateFailureText(entry.health.Category, 0)
		if opts.countDeath {
			entry.consecFailures++
		}
	}
	category := entry.health.Category
	vpnGateHealthMu.Unlock()
	if opts.writeCache {
		recordVpnGateProbeCacheForTagCounted(tag, category, exit.IP, int(exit.Delay),
			vpnGateFailureText(category, 0), opts.countCacheFailure)
	}
	if exit.OK {
		clearVpnGateAlertsForTag(tag)
	}
}

// vpnGateRebuildBackoff is the delay before the next rebuild attempt
// after failures consecutive failures: 15s doubling to a 5m cap, so a
// permanently dead volunteer server is retried a few times an hour,
// not in a hot loop that spams the log and the server.
func vpnGateRebuildBackoff(failures int) time.Duration {
	if failures < 1 {
		failures = 1
	}
	backoff := 15 * time.Second << min(failures-1, 5)
	if backoff > 5*time.Minute {
		backoff = 5 * time.Minute
	}
	return backoff
}

// classifyVpnGateFailure maps a failure text to a test category. The
// kernel does not expose the last retryable error (an AUTH_FAILED under
// auth-retry nointeract retries silently), so classification works from
// the terminal error text and the probe dial error, which between them
// carry the authentication, certificate, handshake and network causes.
func classifyVpnGateFailure(errorText string) string {
	text := strings.ToLower(errorText)
	switch {
	case strings.Contains(text, "authentication failed"),
		strings.Contains(text, "auth_failed"),
		strings.Contains(text, "auth failed"),
		strings.Contains(text, "certificate"),
		strings.Contains(text, "x509"),
		strings.Contains(text, "handshake"),
		strings.Contains(text, "cipher negotiation"),
		strings.Contains(text, "tls"),
		strings.Contains(text, "challenge"):
		return VpnGateTestAuthFailed
	case strings.Contains(text, "timeout"),
		strings.Contains(text, "deadline"),
		strings.Contains(text, "connection refused"),
		strings.Contains(text, "no route"),
		strings.Contains(text, "unreachable"),
		strings.Contains(text, "no such host"),
		strings.Contains(text, "lookup"),
		strings.Contains(text, "connection reset"),
		strings.Contains(text, "i/o timeout"),
		strings.Contains(text, "eof"):
		return VpnGateTestUnreachable
	default:
		return VpnGateTestError
	}
}

// vpnGateFailureText is the short Chinese operator-facing text for a
// failure category. Raw kernel/dial errors are English, long, and
// carry addresses; they belong in the log, not in errText/health
// error. attempt distinguishes a batch probe's first timeout (a
// sequential retry follows) from the retry's own timeout; 0 is a
// single test/monitor observation with no scheduled retry.
func vpnGateFailureText(category string, attempt int) string {
	switch category {
	case VpnGateTestOK:
		return ""
	case VpnGateTestTimeout:
		switch attempt {
		case 1:
			return "握手超时，待复测"
		case 2:
			return "握手超时，复测仍超时"
		default:
			return "握手超时"
		}
	case VpnGateTestAuthFailed:
		return "认证被拒"
	case VpnGateTestUnreachable:
		return "无响应"
	default:
		return "探测冲突/核心异常"
	}
}

// --- node test --------------------------------------------------------------

// testVpnGateNode waits for one node's tunnel, then dials through it
// for the real exit IP. It never reports the kernel's "endpoint is not
// ready yet" and never calls a node usable on handshake alone: ok means
// the echo service answered through the tunnel.
func testVpnGateNode(ctx context.Context, node VpnGateSelectedNode) VpnGateNodeTest {
	result := VpnGateNodeTest{ID: node.ID, Tag: node.Tag}
	probe := vpnGateCore()
	switch {
	case node.Tag == "":
		result.Category = VpnGateTestError
		result.Error = "探测冲突/核心异常"
		return result
	case probe == nil || !probe.IsRunning():
		result.Category = VpnGateTestError
		result.Error = "核心未运行"
		return result
	}

	status, err := probe.WaitEndpointReady(ctx, node.Tag, vpnGateReadyWait)
	if err != nil {
		var terminal *core.EndpointTerminalError
		switch {
		case errors.As(err, &terminal):
			result.Category = classifyVpnGateFailure(terminal.Reason)
			if result.Category == VpnGateTestError {
				result.Category = VpnGateTestAuthFailed
			}
			result.Error = vpnGateFailureText(result.Category, 0)
			recordVpnGateFailureOpts(node.Tag, terminal.Reason, true, true)
		case errors.Is(err, core.ErrEndpointWaitTimeout):
			result.Category = VpnGateTestTimeout
			result.Error = vpnGateFailureText(VpnGateTestTimeout, 0)
			recordVpnGateConnecting(node.Tag)
		default: // context cancelled by the caller
			result.Category = VpnGateTestError
			result.Error = err.Error()
		}
		return result
	}
	if !status.Found || !status.IsOpenVPN {
		result.Category = VpnGateTestError
		result.Error = "探测冲突/核心异常"
		return result
	}

	exit := probe.CheckExitIPContext(ctx, node.Tag, vpnGateProbeTimeout)
	recordVpnGateProbeOpts(node.Tag, exit,
		vpnGateRecordOptions{countDeath: true, writeCache: true, countCacheFailure: true})
	result.OK = exit.OK
	result.ExitIP = exit.IP
	result.DelayMs = exit.Delay
	result.LatencyMs = int(exit.Delay)
	if exit.OK {
		result.Category = VpnGateTestOK
	} else {
		result.Category = classifyVpnGateFailure(exit.Error)
		result.Error = vpnGateFailureText(result.Category, 0)
	}
	return result
}

func recordVpnGateFailure(tag, errorText string) {
	recordVpnGateFailureOpts(tag, errorText, true, false)
}

func recordVpnGateFailureOpts(tag, errorText string, writeCache, countCacheFailure bool) {
	entry := vpnGateHealthEntryFor(tag)
	category := classifyVpnGateFailure(errorText)
	if category == VpnGateTestError {
		category = VpnGateTestAuthFailed
	}
	vpnGateHealthMu.Lock()
	entry.health.State = VpnGateHealthFailed
	entry.health.Category = category
	entry.health.ExitIP = ""
	entry.health.LatencyMs = 0
	entry.health.Error = vpnGateFailureText(category, 0)
	entry.health.Stale = false
	entry.health.LastCheck = time.Now().UTC().Format(time.RFC3339)
	if !entry.terminalCounted {
		entry.consecFailures++
		entry.terminalCounted = true
		if entry.rebuiltSinceReady {
			entry.terminalAfterRebuild = true
		}
	}
	vpnGateHealthMu.Unlock()
	if writeCache {
		recordVpnGateProbeCacheForTagCounted(tag, category, "", 0,
			vpnGateFailureText(category, 0), countCacheFailure)
	}
}

func recordVpnGateConnecting(tag string) {
	entry := vpnGateHealthEntryFor(tag)
	vpnGateHealthMu.Lock()
	defer vpnGateHealthMu.Unlock()
	if entry.health.State != VpnGateHealthReady {
		entry.health.State = VpnGateHealthConnecting
		entry.health.Category = ""
		if entry.connectingSince.IsZero() {
			entry.connectingSince = time.Now()
		}
	}
	entry.health.LastCheck = time.Now().UTC().Format(time.RFC3339)
}

// --- monitor / prewarm / rebuild --------------------------------------------

// StartVpnGateHealthMonitor starts the background health monitor once.
// The app calls it at startup; pool/client-exit reads and materialisation
// also ensure it, so a monitor missed at boot still starts on first use.
func StartVpnGateHealthMonitor() {
	if corePtr == nil {
		// No core object yet (early boot, or a test with no core):
		// do not consume the once, a later call starts it for real.
		return
	}
	vpnGateMonitorOnce.Do(func() {
		go vpnGateHealthLoop()
	})
}

func vpnGateHealthLoop() {
	ticker := time.NewTicker(vpnGateMonitorInterval)
	defer ticker.Stop()
	// First pass soon after start: prewarm whatever was materialised
	// before the panel (re)started instead of waiting a full interval.
	vpnGateHealthTick(context.Background())
	vpnGateProbeScheduleTick(time.Now())
	maintainVpnGateStandbys()
	for {
		select {
		case <-vpnGateMonitorStop:
			return
		case <-ticker.C:
			vpnGateHealthTick(context.Background())
			maintainVpnGateStandbys()
			// The batch-probe schedule rides this loop: it reads the
			// configured interval each tick, so a saved change applies
			// without a restart, and it never starts while a refresh
			// or another probe run is in progress.
			vpnGateProbeScheduleTick(time.Now())
		}
	}
}

// prewarmVpnGateHealth kicks an immediate wait-and-probe for every
// materialised node, after a refresh/selection/pin restart put fresh
// endpoints in the core. It runs in the background: materialisation
// returns at once, health fills in as tunnels come up.
func prewarmVpnGateHealth() {
	StartVpnGateHealthMonitor()
	go func() {
		probe := vpnGateCore()
		if probe == nil || !probe.IsRunning() {
			return
		}
		tags := vpnGateMaterialisedTags()
		// Tags are reused across refreshes (vpngate-jp-1 is whoever
		// ranks first now): drop the previous node's health so its
		// exit IP is never attributed to the new node. The death
		// tracking stays: a pin that was failing before the restart
		// does not get a clean slate from it.
		vpnGateHealthMu.Lock()
		for _, tag := range tags {
			if entry := vpnGateHealthByTag[tag]; entry != nil {
				entry.health = VpnGateHealth{State: VpnGateHealthUnknown}
				// A per-client tag names one node (hash of its id):
				// keep its connecting timer across a restart the
				// panel caused for another pin, or repeated restarts
				// would reset the 120s deadline forever and a stuck
				// exit would never be judged dead. Group/manual
				// tags are reused for whichever node ranks first,
				// so their timer restarts with the fresh endpoint.
				if !strings.HasPrefix(tag, vpnGateTagPrefix+"user-") {
					entry.connectingSince = time.Time{}
					entry.connectingDead = false
					entry.connectingCounted = false
				}
			}
		}
		vpnGateHealthMu.Unlock()
		var wg sync.WaitGroup
		for _, tag := range tags {
			wg.Add(1)
			go func(tag string) {
				defer wg.Done()
				// Wait for the handshake instead of probing a tunnel
				// that cannot answer yet; the check that follows
				// records the resulting state.
				_, _ = probe.WaitEndpointReady(context.Background(), tag, vpnGateReadyWait)
				vpnGateCheckTag(context.Background(), tag)
			}(tag)
		}
		wg.Wait()
	}()
}

// vpnGateMaterialisedTags lists the managed endpoint tags in the
// database: the exit group's members and the per-client pins. Those are
// exactly the pinned exits that must stay warm.
func vpnGateMaterialisedTags() []string {
	db := database.GetDB()
	if db == nil {
		return nil
	}
	var endpoints []model.Endpoint
	if err := db.Find(&endpoints).Error; err != nil {
		return nil
	}
	var tags []string
	for _, endpoint := range endpoints {
		if vpnGateManagedEndpoint(endpoint) || vpnGateUserManagedEndpoint(endpoint) {
			tags = append(tags, endpoint.Tag)
		}
	}
	return tags
}

func vpnGateHealthTick(ctx context.Context) {
	probe := vpnGateCore()
	if probe == nil || !probe.IsRunning() || vpnGateRestarting.Load() {
		return
	}
	tags := vpnGateMaterialisedTags()
	live := make(map[string]bool, len(tags))
	for _, tag := range tags {
		live[tag] = true
	}
	vpnGateHealthMu.Lock()
	for tag := range vpnGateHealthByTag {
		if !live[tag] {
			delete(vpnGateHealthByTag, tag)
		}
	}
	vpnGateHealthMu.Unlock()
	// Assigned exits are probed every tick; run the checks with
	// bounded concurrency (staggered by completion, at most four
	// tunnels dialling the echo service at once) so several pins
	// do not serialise into a minute-long tick, and the probes
	// themselves never contend enough to manufacture failures.
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for _, tag := range tags {
		wg.Add(1)
		go func(tag string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			vpnGateCheckTag(ctx, tag)
		}(tag)
	}
	wg.Wait()
}

// vpnGateCheckTag advances one node's health state machine by one step:
// probe a connected tunnel, note a connecting one, and rebuild a
// terminally failed or long-stuck endpoint when its backoff allows.
// One check per tag at a time; a slow probe never stacks up.
func vpnGateCheckTag(ctx context.Context, tag string) {
	probe := vpnGateCore()
	if probe == nil || !probe.IsRunning() {
		return
	}
	entry := vpnGateHealthEntryFor(tag)
	vpnGateHealthMu.Lock()
	if entry.probing {
		vpnGateHealthMu.Unlock()
		return
	}
	entry.probing = true
	vpnGateHealthMu.Unlock()
	defer func() {
		vpnGateHealthMu.Lock()
		entry.probing = false
		vpnGateHealthMu.Unlock()
	}()

	now := time.Now()
	status := probe.OpenVPNEndpointStatus(tag)
	switch {
	case !status.Found || !status.IsOpenVPN:
		vpnGateHealthMu.Lock()
		entry.health = VpnGateHealth{State: VpnGateHealthUnknown, LastCheck: entry.health.LastCheck}
		vpnGateHealthMu.Unlock()
	case status.Ready():
		// An assigned exit (a pin behind the tag) is probed every
		// monitor tick: two consecutive failures judge it dead in
		// about twenty seconds and the standby takes over. Group
		// members keep the slow cadence -- urltest routes around
		// them and they are not anyone's exit identity.
		pinned := false
		if db := database.GetDB(); db != nil {
			clients, manual, _ := vpnGateFailoverScopes(db, tag)
			pinned = len(clients) > 0 || manual
		}
		vpnGateHealthMu.Lock()
		fresh := !pinned && entry.health.LastCheck != "" &&
			((entry.health.State == VpnGateHealthReady &&
				now.Sub(parseVpnGateHealthTime(entry.health.LastCheck)) < vpnGateReprobeInterval) ||
				(entry.health.State == VpnGateHealthFailed &&
					now.Sub(parseVpnGateHealthTime(entry.health.LastCheck)) < 30*time.Second))
		entry.connectingSince = time.Time{}
		entry.terminalCounted = false
		entry.connectingCounted = false
		entry.connectingDead = false
		vpnGateHealthMu.Unlock()
		if fresh {
			return
		}
		generation := vpnGateRestartGeneration.Load()
		probeTimeout := vpnGateProbeTimeout
		if pinned {
			probeTimeout = vpnGateFastProbeTimeout
		}
		exit := probe.CheckExitIPContext(ctx, tag, probeTimeout)
		if vpnGateRestartGeneration.Load() != generation {
			// The core restarted under the dial: the result describes
			// the restart, not the node. Discard it.
			return
		}
		recordVpnGateProbe(tag, exit)
		if exit.OK {
			return
		}
		// Tunnel up, egress dead (server NAT gone, MTU black hole):
		// a few failed probes earn a rebuild, with backoff -- unless
		// the node is now judged dead and a pinned exit can fail over
		// to a usable same-country node, which replaces it outright.
		vpnGateHealthMu.Lock()
		entry.failures++
		due := entry.failures >= vpnGateProbeFailRebuild && !now.Before(entry.nextRebuild)
		vpnGateHealthMu.Unlock()
		if vpnGateAttemptFailover(tag, "egress probe failing through a connected tunnel: "+exit.Error) {
			return
		}
		if due {
			vpnGateRebuildTag(tag, "egress probe failing through a connected tunnel: "+exit.Error)
		}
	case status.Terminal():
		// The supervisor stopped for good; only a rebuild revives it --
		// or, once the node is judged dead (two consecutive failures,
		// or terminal again after a rebuild), same-country failover
		// replaces the pinned exit and the rebuild is moot.
		category := classifyVpnGateFailure(status.Error)
		if category == VpnGateTestError {
			category = VpnGateTestAuthFailed
		}
		vpnGateHealthMu.Lock()
		entry.connectingSince = time.Time{}
		entry.health.State = VpnGateHealthFailed
		entry.health.Category = category
		entry.health.ExitIP = ""
		entry.health.LatencyMs = 0
		entry.health.Error = vpnGateFailureText(category, 0)
		entry.health.Stale = false
		entry.health.LastCheck = now.UTC().Format(time.RFC3339)
		if !entry.terminalCounted {
			entry.consecFailures++
			entry.terminalCounted = true
			if entry.rebuiltSinceReady {
				entry.terminalAfterRebuild = true
			}
		}
		if entry.nextRebuild.IsZero() {
			entry.failures++
			entry.nextRebuild = now.Add(vpnGateRebuildBackoff(entry.failures))
		}
		due := !now.Before(entry.nextRebuild)
		vpnGateHealthMu.Unlock()
		recordVpnGateProbeCacheForTag(tag, category, "", 0, vpnGateFailureText(category, 0))
		if vpnGateAttemptFailover(tag, "terminal endpoint failure: "+status.Error) {
			return
		}
		if due {
			vpnGateRebuildTag(tag, "terminal endpoint failure: "+status.Error)
		}
	default: // connecting / auth-pending: kernel supervisor is retrying
		vpnGateHealthMu.Lock()
		if entry.connectingSince.IsZero() {
			entry.connectingSince = now
		}
		entry.terminalCounted = false
		connectingFor := now.Sub(entry.connectingSince)
		stuck := connectingFor >= vpnGateConnectingTimeoutFor(tag)
		if stuck {
			// auth_retry keeps retrying silently, so this state
			// never turns terminal on its own: past the timeout
			// the node is judged dead outright (not one of three
			// observations) and the pin fails over below.
			entry.health.State = VpnGateHealthFailed
			entry.health.Category = VpnGateTestTimeout
			entry.health.Error = "连接超时"
			entry.health.Stale = false
			entry.health.LastCheck = now.UTC().Format(time.RFC3339)
			entry.connectingDead = true
			if !entry.connectingCounted {
				entry.consecFailures++
				entry.connectingCounted = true
			}
		} else {
			entry.health.State = VpnGateHealthConnecting
			entry.health.Category = ""
			if status.State == "auth-pending" {
				entry.health.Error = "等待认证"
			} else {
				entry.health.Error = ""
			}
		}
		entry.health.ExitIP = ""
		entry.health.LatencyMs = 0
		entry.health.LastCheck = now.UTC().Format(time.RFC3339)
		due := connectingFor >= vpnGateConnectingRebuild && !now.Before(entry.nextRebuild)
		vpnGateHealthMu.Unlock()
		if stuck {
			recordVpnGateProbeCacheForTag(tag, VpnGateTestTimeout, "", 0, "连接超时")
			// Switch first, rebuild only if the pin could not move
			// (no usable same-country node, auto group): rebuilding
			// the dead endpoint must never delay the failover.
			// While no candidate exists this retries on the
			// failover cooldown, so a candidate measured usable
			// meanwhile is picked up without waiting for a rebuild.
			if vpnGateAttemptFailover(tag, "connecting timeout: still connecting after "+
				connectingFor.Round(time.Second).String()+
				" (auth_retry backoff exhausted, tunnel never came up)") {
				return
			}
		}
		if due {
			vpnGateRebuildTag(tag, "stuck connecting for "+connectingFor.Round(time.Second).String())
		}
	}
}

func parseVpnGateHealthTime(value string) time.Time {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}
	}
	return parsed
}

// vpnGateRebuildTag replaces one managed endpoint in the running core
// with a fresh instance built from its stored row, then re-creates the
// exit group when the tag is a group member: urltest/selector groups
// cache member endpoint pointers at start, so a rebuilt endpoint the
// group does not re-resolve would leave routed traffic dialling the
// dead instance. Per-client endpoints are resolved by tag per
// connection and need no group step. Failures back off; success resets
// the entry to connecting for the monitor to probe.
func vpnGateRebuildTag(tag, reason string) {
	probe := vpnGateCore()
	db := database.GetDB()
	if probe == nil || db == nil {
		return
	}
	entry := vpnGateHealthEntryFor(tag)
	fail := func(err error) {
		vpnGateHealthMu.Lock()
		entry.failures++
		entry.nextRebuild = time.Now().Add(vpnGateRebuildBackoff(entry.failures))
		entry.health.State = VpnGateHealthFailed
		entry.health.Error = "探测冲突/核心异常"
		entry.health.LastCheck = time.Now().UTC().Format(time.RFC3339)
		vpnGateHealthMu.Unlock()
		logger.Warning("vpngate health: rebuild ", tag, " failed: ", err)
	}

	var endpoint model.Endpoint
	if err := db.Where("tag = ?", tag).Limit(1).Find(&endpoint).Error; err != nil {
		fail(err)
		return
	}
	if endpoint.Tag != tag || (!vpnGateManagedEndpoint(endpoint) && !vpnGateUserManagedEndpoint(endpoint)) {
		// No longer materialised (refresh removed it): nothing to revive.
		vpnGateHealthMu.Lock()
		delete(vpnGateHealthByTag, tag)
		vpnGateHealthMu.Unlock()
		return
	}
	config, err := endpoint.MarshalJSON()
	if err != nil {
		fail(err)
		return
	}
	logger.Info("vpngate health: rebuilding endpoint ", tag, " (", reason, ")")
	if err := probe.RemoveEndpoint(tag); err != nil && !errors.Is(err, os.ErrInvalid) {
		fail(err)
		return
	}
	if err := probe.AddEndpoint(config); err != nil {
		fail(err)
		return
	}
	if vpnGateManagedEndpoint(endpoint) {
		var group model.Outbound
		if err := db.Where("tag = ?", VpnGateExitTag).Limit(1).Find(&group).Error; err == nil &&
			group.Tag == VpnGateExitTag && (group.Type == "urltest" || group.Type == "selector") {
			groupConfig, err := group.MarshalJSON()
			if err == nil {
				err = probe.ReplaceOutbound(VpnGateExitTag, groupConfig)
			}
			if err != nil {
				fail(err)
				return
			}
		}
	}
	vpnGateHealthMu.Lock()
	entry.health = VpnGateHealth{State: VpnGateHealthConnecting, LastCheck: time.Now().UTC().Format(time.RFC3339)}
	entry.connectingSince = time.Now()
	// The fresh instance gets its own chance: a terminal failure from
	// here is "still failing after a rebuild" and judges the node
	// dead for failover, without waiting for three observations.
	entry.rebuiltSinceReady = true
	entry.terminalCounted = false
	entry.connectingCounted = false
	entry.connectingDead = false
	entry.nextRebuild = time.Now().Add(vpnGateRebuildBackoff(entry.failures + 1))
	vpnGateHealthMu.Unlock()
}
