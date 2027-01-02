package service

// Batch probing of the VPN Gate pool: every node of the selected
// countries (or, with no country selected, the best-ranked
// vpnGateProbeMaxUnfiltered of the whole pool, reported truncated) is
// really dialled -- a temporary openvpn-client endpoint with the same
// construction as a materialised one (detour warp-free, auth_retry
// nointeract, MTU capped at 1400), waited on for readiness, then asked
// for its real exit IP -- and the outcome is persisted per stable node
// id so getVpnGatePool shows a measured state for the whole country,
// across refreshes and panel restarts, instead of "unknown" for every
// node that is not materialised. That cache is also what same-country
// failover chooses a replacement from (service/vpngate_failover.go),
// so a probe result is never the pool list's ping column dressed up:
// ok means the echo service answered through that node's tunnel.
//
// A node that is already materialised (exit group member, manual pick,
// per-client pin) is not given a second temporary endpoint: its live
// health is reused when fresh, otherwise it is probed through its own
// tag. Temporary endpoints exist only in the running core, never in
// the database, and are removed as each node finishes, so a probe run
// cannot pollute the stored configuration; a core restart drops any
// that were in flight, which is also why a refresh cancels a run
// instead of overlapping it.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/alireza0/s-ui/core"
	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
	"github.com/alireza0/s-ui/logger"
	"github.com/alireza0/s-ui/util/common"

	"gorm.io/gorm"
)

const (
	// vpnGateProbeMaxUnfiltered caps a run with no country selected.
	vpnGateProbeMaxUnfiltered = 60
	// vpnGateProbeReuseHealth is how fresh a materialised node's
	// failed live health may be for the batch to reuse it instead of
	// probing the same endpoint again (self-conflict).
	vpnGateProbeReuseHealth = 90 * time.Second
	// vpnGateProbeReuseReadyHealth is the reuse window for a ready
	// materialised node: the monitor re-probes ready nodes every
	// 90s, so a ready reading inside 10 minutes is a live tunnel,
	// not a stale promise, and re-dialling it only risks a false
	// failure overwriting a working exit.
	vpnGateProbeReuseReadyHealth = 10 * time.Minute
)

// Batch pacing, variables so tests can shrink them. Two tunnels at a
// time, starts staggered: four simultaneous handshakes through one
// WARP free node contended with each other and timed out in whole
// waves of four at the old 45s deadline, including nodes that work.
var (
	vpnGateProbeConcurrency = 2
	vpnGateProbeStagger     = 2500 * time.Millisecond
	// vpnGateProbePrecheckTimeout bounds the TCP reachability
	// pre-check through warp-free before a temporary endpoint is
	// created.
	vpnGateProbePrecheckTimeout = 10 * time.Second
)

// Per-node bounds, variables so tests can shrink them. The wait is
// the same 90s a node test allows (outlasting the supervisor's 60s
// auth-retry backoff); the exit dial gets its own 15s once the
// tunnel is up.
var (
	vpnGateProbeReadyWait   = vpnGateReadyWait
	vpnGateProbeExitTimeout = vpnGateProbeTimeout
)

// VpnGateProbeStatus is the batch-probe summary getVpnGateProbe and
// getVpnGatePool's probe field return. StartedAt/FinishedAt are
// RFC3339, empty when no run has happened (FinishedAt also empty
// while running). Done counts finished attempts, including ones a
// cancellation cut short; Truncated says the target list was capped
// (no country selected and the pool is larger than the cap).
// IntervalMinutes and AutoFailover echo the current configuration.
type VpnGateProbeStatus struct {
	Running         bool   `json:"running"`
	Total           int    `json:"total"`
	Done            int    `json:"done"`
	StartedAt       string `json:"started_at"`
	FinishedAt      string `json:"finished_at"`
	IntervalMinutes int    `json:"interval_minutes"`
	AutoFailover    bool   `json:"auto_failover"`
	Truncated       bool   `json:"truncated"`
	Cancelled       bool   `json:"cancelled"`
	Error           string `json:"error,omitempty"`
	// Phase is "probe" for the first round, "retry" while failed
	// nodes are re-probed sequentially, "done" after. Total/Done
	// grow to include the retry round, so progress never goes
	// backwards; RetryTotal/RetryDone break the retry round out.
	// Additive fields: older clients ignore them.
	Phase      string `json:"phase,omitempty"`
	RetryTotal int    `json:"retry_total,omitempty"`
	RetryDone  int    `json:"retry_done,omitempty"`
}

type vpnGateProbeRun struct {
	cancel context.CancelFunc
	done   chan struct{}
	status VpnGateProbeStatus
}

var (
	vpnGateProbeMu      sync.Mutex
	vpnGateProbeCurrent *vpnGateProbeRun
	// vpnGateProbeNodeFn is the per-node probe, a variable so tests
	// can script outcomes and observe the concurrency bound without
	// tunnels. materialisedTag is "" for a temporary-endpoint probe.
	vpnGateProbeNodeFn = probeVpnGatePoolNode
	// vpnGateProbeScheduleRetry throttles scheduled-start retries
	// after a refused start (core down, warp-free missing).
	vpnGateProbeScheduleRetry time.Time
)

// vpnGateProbeTargets picks a run's nodes: every node of the selected
// countries, or the best-ranked vpnGateProbeMaxUnfiltered of the whole
// pool when no country is selected. Ranked order, so a truncated run
// covers the nodes selection would pick first.
func vpnGateProbeTargets(nodes []model.VpnGateNode, cfg *VpnGateConfig) ([]model.VpnGateNode, bool) {
	ranked := append([]model.VpnGateNode{}, nodes...)
	sort.Slice(ranked, func(i, j int) bool { return vpnGateLess(ranked[i], ranked[j]) })
	if len(cfg.Countries) == 0 {
		if len(ranked) > vpnGateProbeMaxUnfiltered {
			return ranked[:vpnGateProbeMaxUnfiltered], true
		}
		return ranked, false
	}
	wanted := map[string]bool{}
	for _, country := range cfg.Countries {
		wanted[country] = true
	}
	targets := []model.VpnGateNode{}
	for _, node := range ranked {
		if wanted[node.CountryShort] {
			targets = append(targets, node)
		}
	}
	return targets, false
}

// StartVpnGateProbe starts a batch probe run in the background and
// returns its status; progress is read with GetVpnGateProbe and the
// run can be cancelled with CancelVpnGateProbe. Starting while a run
// is already in progress returns that run's status (idempotent -- a
// double-click must not queue a second sweep). A run is refused while
// a pool refresh is replacing the pool/restarting the core, while the
// pool is disabled, or without a running core and warp-free to detour
// through: every node would only record the same infrastructure
// error over its last real state.
// countries overrides the probe scope for this run when non-nil
// (empty = whole pool); nil probes the saved selection. The stored
// configuration is never changed by an override.
func (s *VpnGateService) StartVpnGateProbe(countries []string) (*VpnGateProbeStatus, error) {
	return startVpnGateProbe(false, countries)
}

func startVpnGateProbe(scheduled bool, countriesOverride []string) (*VpnGateProbeStatus, error) {
	vpnGateProbeMu.Lock()
	if vpnGateProbeCurrent != nil && vpnGateProbeCurrent.status.Running {
		status := vpnGateProbeCurrent.status
		vpnGateProbeMu.Unlock()
		cfg, err := (&VpnGateService{}).GetVpnGateConfig()
		if err == nil {
			status.IntervalMinutes = cfg.ProbeIntervalMinutes
			status.AutoFailover = cfg.AutoFailover
		}
		return &status, nil
	}
	vpnGateProbeMu.Unlock()

	if vpnGateRefreshActive.Load() || vpnGateRestarting.Load() {
		return nil, common.NewError("a VPN Gate refresh is in progress; probe again when it finishes")
	}
	cfg, err := (&VpnGateService{}).GetVpnGateConfig()
	if err != nil {
		return nil, err
	}
	if countriesOverride != nil {
		countries, err := normalizeVpnGateCountries(countriesOverride)
		if err != nil {
			return nil, err
		}
		cfg.Countries = countries
	}
	if !cfg.Enabled {
		return nil, common.NewError("VPN Gate pool is disabled; enable it before probing")
	}
	db := database.GetDB()
	if !vpnGateWarpFreePresent(db) {
		return nil, common.NewError("waiting for warp-free: configure the free node first; probe endpoints detour through it")
	}
	probe := vpnGateCore()
	if probe == nil || !probe.IsRunning() {
		return nil, common.NewError("core not running; start the core before probing")
	}
	var nodes []model.VpnGateNode
	if err := db.Find(&nodes).Error; err != nil {
		return nil, err
	}
	if len(nodes) == 0 {
		return nil, common.NewError("VPN Gate pool is empty; refresh the pool first")
	}
	targets, truncated := vpnGateProbeTargets(nodes, cfg)
	var endpoints []model.Endpoint
	if err := db.Find(&endpoints).Error; err != nil {
		return nil, err
	}
	materialised := vpnGateMaterialisedNodeTags(nodes, endpoints)

	ctx, cancel := context.WithCancel(context.Background())
	run := &vpnGateProbeRun{
		cancel: cancel,
		done:   make(chan struct{}),
		status: VpnGateProbeStatus{
			Running:         true,
			Total:           len(targets),
			StartedAt:       time.Now().UTC().Format(time.RFC3339),
			IntervalMinutes: cfg.ProbeIntervalMinutes,
			AutoFailover:    cfg.AutoFailover,
			Truncated:       truncated,
			Phase:           "probe",
		},
	}
	vpnGateProbeMu.Lock()
	if vpnGateProbeCurrent != nil && vpnGateProbeCurrent.status.Running {
		// Lost a start race: report the run that won.
		status := vpnGateProbeCurrent.status
		vpnGateProbeMu.Unlock()
		cancel()
		return &status, nil
	}
	vpnGateProbeCurrent = run
	vpnGateProbeMu.Unlock()

	recordVpnGateProbeRun(run.status)
	if err := db.Transaction(func(tx *gorm.DB) error {
		return setVpnGateSetting(tx, settingVpnGateProbeLastStart,
			strconv.FormatInt(time.Now().Unix(), 10))
	}); err != nil {
		logger.Warning("vpngate probe: record last start: ", err)
	}
	logger.Info("vpngate probe: started for ", len(targets), " nodes",
		map[bool]string{true: " (scheduled)", false: ""}[scheduled])
	go runVpnGateProbe(ctx, run, targets, materialised)
	status := snapshotVpnGateProbeRun(run)
	return &status, nil
}

// GetVpnGateProbe reports the current or last run, with the current
// configuration's interval and auto_failover switch. After a panel
// restart the last run's summary is read back from settings, and the
// per-node results from the probe cache on getVpnGatePool.
func (s *VpnGateService) GetVpnGateProbe() (*VpnGateProbeStatus, error) {
	cfg, err := s.GetVpnGateConfig()
	if err != nil {
		return nil, err
	}
	status := vpnGateProbeStatus(cfg)
	return &status, nil
}

// snapshotVpnGateProbeRun reads a run's status under the mutex the
// workers increment Done with.
func snapshotVpnGateProbeRun(run *vpnGateProbeRun) VpnGateProbeStatus {
	vpnGateProbeMu.Lock()
	defer vpnGateProbeMu.Unlock()
	return run.status
}

func vpnGateProbeStatus(cfg *VpnGateConfig) VpnGateProbeStatus {
	vpnGateProbeMu.Lock()
	if vpnGateProbeCurrent != nil {
		status := vpnGateProbeCurrent.status
		vpnGateProbeMu.Unlock()
		status.IntervalMinutes = cfg.ProbeIntervalMinutes
		status.AutoFailover = cfg.AutoFailover
		return status
	}
	vpnGateProbeMu.Unlock()
	status := VpnGateProbeStatus{
		IntervalMinutes: cfg.ProbeIntervalMinutes,
		AutoFailover:    cfg.AutoFailover,
	}
	if db := database.GetDB(); db != nil {
		if value, ok, err := vpnGateSetting(db, settingVpnGateProbeLastRun); err == nil && ok && value != "" {
			var stored VpnGateProbeStatus
			if json.Unmarshal([]byte(value), &stored) == nil {
				stored.Running = false // a stored run never survives a restart
				stored.IntervalMinutes = cfg.ProbeIntervalMinutes
				stored.AutoFailover = cfg.AutoFailover
				return stored
			}
		}
	}
	return status
}

// CancelVpnGateProbe cancels the running batch, if any. In-flight
// nodes abandon their wait/dial and their temporary endpoints are
// removed; nodes not yet started are skipped and keep their previous
// cached state. Cancelling with nothing running is a no-op returning
// the last status.
func (s *VpnGateService) CancelVpnGateProbe() (*VpnGateProbeStatus, error) {
	vpnGateProbeMu.Lock()
	run := vpnGateProbeCurrent
	running := run != nil && run.status.Running
	vpnGateProbeMu.Unlock()
	if running && run.cancel != nil {
		run.cancel()
	}
	return s.GetVpnGateProbe()
}

// cancelVpnGateProbeAndWait cancels a running batch and waits (bounded)
// for its workers to clean up their temporary endpoints. Refresh uses
// it so the core restart it is about to do does not strand probe
// goroutines dialling through a dead box.
func cancelVpnGateProbeAndWait(timeout time.Duration) {
	vpnGateProbeMu.Lock()
	run := vpnGateProbeCurrent
	running := run != nil && run.status.Running
	vpnGateProbeMu.Unlock()
	if !running {
		return
	}
	if run.cancel != nil {
		run.cancel()
	}
	select {
	case <-run.done:
	case <-time.After(timeout):
		logger.Warning("vpngate probe: still finishing after cancel wait; continuing")
	}
}

func recordVpnGateProbeRun(status VpnGateProbeStatus) {
	db := database.GetDB()
	if db == nil {
		return
	}
	raw, err := json.Marshal(status)
	if err != nil {
		return
	}
	if err := db.Transaction(func(tx *gorm.DB) error {
		return setVpnGateSetting(tx, settingVpnGateProbeLastRun, string(raw))
	}); err != nil {
		logger.Warning("vpngate probe: record run summary: ", err)
	}
}

// vpnGateProbeAttemptKey carries the round (1 first, 2 retry) to
// the per-node probe so its timeout text can say 待复测 vs 复测仍超时.
type vpnGateProbeAttemptKey struct{}

func vpnGateProbeAttempt(ctx context.Context) int {
	if attempt, ok := ctx.Value(vpnGateProbeAttemptKey{}).(int); ok {
		return attempt
	}
	return 0
}

// runVpnGateProbe is the batch scheduler: round one probes every
// target at vpnGateProbeConcurrency with staggered starts; every
// node that failed (and was not a reused materialised reading) is
// then re-probed sequentially, one at a time with a fresh temporary
// endpoint, because a single wave of contention or one supervisor
// backoff gap must not brand a working node failed. Results persist
// as they land; a cancelled run writes no failure cache.
func runVpnGateProbe(ctx context.Context, run *vpnGateProbeRun, targets []model.VpnGateNode, materialised map[string]string) {
	defer close(run.done)
	failed := runVpnGateProbeRound(ctx, run, targets, materialised, vpnGateProbeConcurrency, 1)
	if ctx.Err() == nil && len(failed) > 0 {
		vpnGateProbeMu.Lock()
		run.status.Phase = "retry"
		run.status.RetryTotal = len(failed)
		run.status.Total += len(failed)
		vpnGateProbeMu.Unlock()
		recordVpnGateProbeRun(snapshotVpnGateProbeRun(run))
		logger.Info("vpngate probe: retrying ", len(failed), " failed nodes sequentially")
		runVpnGateProbeRound(ctx, run, failed, materialised, 1, 2)
	}

	vpnGateProbeMu.Lock()
	run.status.Running = false
	run.status.Phase = "done"
	run.status.FinishedAt = time.Now().UTC().Format(time.RFC3339)
	run.status.Cancelled = ctx.Err() != nil
	status := run.status
	vpnGateProbeMu.Unlock()
	recordVpnGateProbeRun(status)
	logger.Info("vpngate probe: finished ", status.Done, "/", status.Total,
		map[bool]string{true: " (cancelled)", false: ""}[status.Cancelled])
	if !status.Cancelled {
		// Fresh cache may hold the replacement a dead pin was waiting
		// for (its alert said no usable same-country node).
		vpnGateFailoverSweep()
	}
}

// runVpnGateProbeRound probes targets at the given concurrency with
// staggered starts and returns the nodes whose attempt failed and
// may be retried (round one only; round two's return is ignored).
func runVpnGateProbeRound(ctx context.Context, run *vpnGateProbeRun, targets []model.VpnGateNode, materialised map[string]string, concurrency, attempt int) []model.VpnGateNode {
	if concurrency < 1 {
		concurrency = 1
	}
	ctx = context.WithValue(ctx, vpnGateProbeAttemptKey{}, attempt)
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var failed []model.VpnGateNode
	var nextStart time.Time
	for _, node := range targets {
		if ctx.Err() != nil {
			break
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		// Stagger starts so simultaneous handshakes do not contend
		// for the one warp-free detour in lockstep.
		if wait := time.Until(nextStart); wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				<-sem
			}
			if ctx.Err() != nil {
				break
			}
		}
		nextStart = time.Now().Add(vpnGateProbeStagger)
		wg.Add(1)
		go func(node model.VpnGateNode) {
			defer wg.Done()
			defer func() { <-sem }()
			result := vpnGateProbeNodeFn(ctx, node, materialised[vpnGateNodeID(node)])
			if ctx.Err() == nil {
				// Each batch attempt is a distinct observation for
				// the ready-cache debounce; a reused materialised
				// reading is not (the monitor already recorded it).
				result.countFailure = !result.reused
				storeVpnGateProbeState(result)
				if result.category != VpnGateTestOK && !result.reused {
					mu.Lock()
					failed = append(failed, node)
					mu.Unlock()
				}
			}
			// A cancelled attempt counts as done (the run is over)
			// but writes no cache row: its "error" would overwrite a
			// real measured state with the operator's cancel.
			vpnGateProbeMu.Lock()
			run.status.Done++
			if attempt == 2 {
				run.status.RetryDone++
			}
			vpnGateProbeMu.Unlock()
		}(node)
	}
	wg.Wait()
	return failed
}

// vpnGateProbeResult is one node's measured outcome, ready to persist.
type vpnGateProbeResult struct {
	nodeID   string
	country  string
	category string
	exitIP   string
	latency  int
	errText  string
	// reused marks a materialised node's existing health reading
	// taken over as-is: no retry, and storing it does not count as
	// a new failure observation for the debounce.
	reused bool
	// countFailure marks a distinct failed observation for the
	// ready-cache debounce (batch attempts, single-node tests).
	// Monitor repeats leave it false and are time-throttled.
	countFailure bool
}

// probeVpnGatePoolNode really dials one pool node. A materialised
// node reuses its health when it is a recent ready (10 minutes) or a
// fresh failed reading, and otherwise probes through its own
// endpoint tag; any other node is pre-checked for TCP reachability
// through warp-free, then gets a temporary endpoint (same
// construction as a materialised one) that is removed before return.
func probeVpnGatePoolNode(ctx context.Context, node model.VpnGateNode, materialisedTag string) vpnGateProbeResult {
	result := vpnGateProbeResult{nodeID: vpnGateNodeID(node), country: node.CountryShort}
	attempt := vpnGateProbeAttempt(ctx)
	probe := vpnGateCore()
	if probe == nil || !probe.IsRunning() {
		result.category = VpnGateTestError
		result.errText = "核心未运行"
		return result
	}

	tag := materialisedTag
	if tag != "" {
		if health := vpnGateHealthSnapshot(tag); health.LastCheck != "" {
			age := time.Since(parseVpnGateHealthTime(health.LastCheck))
			reuse := (health.State == VpnGateHealthReady && age < vpnGateProbeReuseReadyHealth) ||
				(health.State == VpnGateHealthFailed && age < vpnGateProbeReuseHealth)
			if reuse {
				// Already measured by the monitor/prewarm: reuse it
				// instead of dialling the same tunnel again and
				// risking a self-inflicted false failure.
				result.category = health.Category
				if result.category == "" {
					if health.State == VpnGateHealthReady {
						result.category = VpnGateTestOK
					} else {
						result.category = classifyVpnGateFailure(health.Error)
					}
				}
				result.exitIP = health.ExitIP
				result.latency = health.LatencyMs
				result.errText = vpnGateFailureText(result.category, attempt)
				result.reused = true
				return result
			}
		}
		// Live health unknown/stale but the persisted cache has a
		// recent ready (panel restarted, monitor has not re-probed
		// yet): that reading is still the node's measured state.
		if cached, ok := vpnGateCachedReadyResult(result.nodeID); ok {
			cached.country = result.country
			return cached
		}
	} else {
		if vpnGatePrecheckUnreachable(ctx, probe, node) {
			result.category = VpnGateTestUnreachable
			result.errText = vpnGateFailureText(VpnGateTestUnreachable, attempt)
			return result
		}
		if ctx.Err() != nil {
			result.category = VpnGateTestError
			result.errText = vpnGateFailureText(VpnGateTestError, attempt)
			return result
		}
		tag = vpnGateProbeEndpointTag(result.nodeID)
		node.Tag = tag
		endpoint, err := vpnGateEndpoint(node)
		if err != nil {
			logger.Warning("vpngate probe: build endpoint for ", result.nodeID, ": ", err)
			result.category = VpnGateTestError
			result.errText = vpnGateFailureText(VpnGateTestError, attempt)
			return result
		}
		ext, _ := json.Marshal(map[string]string{"managed": "vpngate-probe", "node_id": result.nodeID})
		endpoint.Ext = ext
		config, err := endpoint.MarshalJSON()
		if err != nil {
			result.category = VpnGateTestError
			result.errText = vpnGateFailureText(VpnGateTestError, attempt)
			return result
		}
		if err := probe.AddEndpoint(config); err != nil {
			logger.Warning("vpngate probe: add temporary endpoint ", tag, ": ", err)
			result.category = VpnGateTestError
			result.errText = "探测冲突"
			return result
		}
		defer func() {
			if err := probe.RemoveEndpoint(tag); err != nil {
				// A core restart in between already dropped it; any
				// other failure leaves a tunnel up for nobody, so
				// say so loudly.
				logger.Warning("vpngate probe: remove temporary endpoint ", tag, ": ", err)
			}
		}()
	}

	status, err := probe.WaitEndpointReady(ctx, tag, vpnGateProbeReadyWait)
	if err != nil {
		var terminal *core.EndpointTerminalError
		switch {
		case errors.As(err, &terminal):
			result.category = classifyVpnGateFailure(terminal.Reason)
			if result.category == VpnGateTestError {
				result.category = VpnGateTestAuthFailed
			}
			result.errText = vpnGateFailureText(result.category, attempt)
			if materialisedTag != "" {
				recordVpnGateFailureOpts(tag, terminal.Reason, false, false)
			}
		case errors.Is(err, core.ErrEndpointWaitTimeout):
			result.category = VpnGateTestTimeout
			result.errText = vpnGateFailureText(VpnGateTestTimeout, attempt)
			if materialisedTag != "" {
				// Display connecting (a ready reading is kept), but
				// do not count this towards failover death: one
				// batch probe, even with its retry, is one episode
				// and the monitor owns the death counter.
				recordVpnGateConnecting(tag)
			}
		default: // cancelled
			result.category = VpnGateTestError
			result.errText = vpnGateFailureText(VpnGateTestError, attempt)
		}
		return result
	}
	if !status.Found || !status.IsOpenVPN {
		result.category = VpnGateTestError
		result.errText = "探测冲突/核心异常"
		return result
	}
	exit := probe.CheckExitIPContext(ctx, tag, vpnGateProbeExitTimeout)
	if materialisedTag != "" {
		recordVpnGateProbeOpts(tag, exit, vpnGateRecordOptions{})
	}
	result.exitIP = exit.IP
	result.latency = int(exit.Delay)
	if exit.OK {
		result.category = VpnGateTestOK
	} else {
		result.category = classifyVpnGateFailure(exit.Error)
		result.errText = vpnGateFailureText(result.category, attempt)
		result.exitIP = ""
		result.latency = 0
	}
	return result
}

// vpnGateCachedReadyResult returns a reused ok result when the
// persisted probe cache holds a ready reading inside the ready
// reuse window.
func vpnGateCachedReadyResult(nodeID string) (vpnGateProbeResult, bool) {
	db := database.GetDB()
	if db == nil || !db.Migrator().HasTable(&model.VpnGateProbeState{}) {
		return vpnGateProbeResult{}, false
	}
	var row model.VpnGateProbeState
	if err := db.Where("node_id = ?", nodeID).Limit(1).Find(&row).Error; err != nil ||
		row.NodeID != nodeID || row.State != VpnGateHealthReady ||
		row.Category != VpnGateTestOK || row.LastCheck <= 0 ||
		time.Since(time.Unix(row.LastCheck, 0)) >= vpnGateProbeReuseReadyHealth {
		return vpnGateProbeResult{}, false
	}
	return vpnGateProbeResult{
		nodeID: nodeID, category: VpnGateTestOK,
		exitIP: row.ExitIP, latency: row.LatencyMs, reused: true,
	}, true
}

// vpnGatePrecheckUnreachable is the fast first stage for a
// non-materialised node: for a TCP remote, dial server:port through
// warp-free (the same detour the temporary endpoint would use --
// never a direct dial from the panel, which would leak the server's
// address and judge a different path) and close at once. Only a
// definite refusal/no-route/DNS failure marks the node unreachable
// without a tunnel attempt; a timeout, reset or any other ambiguous
// error is uncertain and falls through to the full tunnel judgement, and
// UDP remotes have no connection semantics to pre-check, so they
// always go straight to the tunnel.
func vpnGatePrecheckUnreachable(ctx context.Context, probe vpnGateCoreProbe, node model.VpnGateNode) bool {
	parsed, err := parseVpnGateOpenVPN(node.OpenVPNConfig)
	if err != nil || !strings.HasPrefix(strings.ToLower(parsed.Network), "tcp") {
		return false
	}
	conn, err := probe.DialThroughTag(ctx, FreeNodeTag, "tcp", parsed.Server, parsed.Port,
		vpnGateProbePrecheckTimeout)
	if err == nil {
		_ = conn.Close()
		return false
	}
	if ctx.Err() != nil {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH) {
		return true
	}
	text := strings.ToLower(err.Error())
	for _, definite := range []string{
		"connection refused", "no route to host", "network is unreachable",
		"host is unreachable", "no such host", "name or service not known",
	} {
		if strings.Contains(text, definite) {
			return true
		}
	}
	// Uncertain (timeout/reset/generic proxy error): not a failure.
	logger.Info("vpngate probe: precheck inconclusive for ", vpnGateNodeID(node), ": ", err)
	return false
}

// vpnGateProbeEndpointTag derives a temporary endpoint's tag from the
// node id, distinct from the group (vpngate-<cc>-<n>) and per-client
// (vpngate-user-<hash>) namespaces.
func vpnGateProbeEndpointTag(nodeID string) string {
	sum := sha256.Sum256([]byte(nodeID))
	return vpnGateTagPrefix + "probe-" + hex.EncodeToString(sum[:8])
}

// --- persisted probe cache ---------------------------------------------------

var vpnGateProbeCacheMu sync.Mutex

// storeVpnGateProbeState upserts one measured result, debounced
// against a ready cache: an ok result writes ready at once and
// clears any pending failure; a failure against a ready row only
// records a pending failure (count/time/category) and keeps the
// ready state, exit IP and last-ok time, and only a second
// consecutive failure degrades the row to failed. One bad wave --
// contention, a supervisor backoff gap, a restarting volunteer
// server -- must not flip a working node to failed (and out of the
// failover candidate pool); the batch retry is the second
// observation, so a node that fails both rounds does degrade.
// Writes are serialised against the SQLite write lock. Monitor
// repeats of the same pending failure inside a minute do not count
// again (countFailure marks the distinct observations: batch
// attempts and single-node tests).
func storeVpnGateProbeState(result vpnGateProbeResult) {
	db := database.GetDB()
	if db == nil || !db.Migrator().HasTable(&model.VpnGateProbeState{}) {
		return
	}
	now := time.Now().Unix()
	vpnGateProbeCacheMu.Lock()
	defer vpnGateProbeCacheMu.Unlock()
	var existing model.VpnGateProbeState
	err := db.Where("node_id = ?", result.nodeID).Limit(1).Find(&existing).Error
	if err != nil {
		logger.Warning("vpngate probe: read cache for ", result.nodeID, ": ", err)
		return
	}
	exists := existing.NodeID == result.nodeID

	if result.category == VpnGateTestOK {
		if exists && existing.Category == VpnGateTestOK && existing.PendingFailures == 0 &&
			existing.ExitIP == result.exitIP && existing.LatencyMs == result.latency &&
			now-existing.LastCheck < 60 {
			return
		}
		row := model.VpnGateProbeState{
			NodeID: result.nodeID, CountryShort: result.country,
			State: VpnGateHealthReady, Category: VpnGateTestOK,
			ExitIP: result.exitIP, LatencyMs: result.latency,
			LastCheck: now,
		}
		if exists {
			row.Id = existing.Id
			err = db.Save(&row).Error
		} else {
			err = db.Create(&row).Error
		}
		if err != nil {
			logger.Warning("vpngate probe: store cache for ", result.nodeID, ": ", err)
		}
		return
	}

	// Failure.
	if exists && existing.State == VpnGateHealthReady {
		if !result.countFailure && existing.PendingFailures > 0 &&
			existing.PendingCategory == result.category &&
			now-existing.PendingFailureAt < 60 {
			return // monitor repeat of the same pending failure
		}
		pending := existing.PendingFailures + 1
		if pending < 2 {
			existing.PendingFailures = pending
			existing.PendingFailureAt = now
			existing.PendingCategory = result.category
			if err := db.Save(&existing).Error; err != nil {
				logger.Warning("vpngate probe: store pending failure for ", result.nodeID, ": ", err)
			}
			return
		}
		// Second consecutive failure: degrade below.
	} else if exists && existing.Category == result.category &&
		existing.Error == result.errText && now-existing.LastCheck < 60 {
		return // same failed state re-reported inside a minute
	}
	row := model.VpnGateProbeState{
		NodeID: result.nodeID, CountryShort: result.country,
		State: VpnGateHealthFailed, Category: result.category,
		Error: result.errText, LastCheck: now,
	}
	if exists {
		row.Id = existing.Id
		err = db.Save(&row).Error
	} else {
		err = db.Create(&row).Error
	}
	if err != nil {
		logger.Warning("vpngate probe: store cache for ", result.nodeID, ": ", err)
	}
}

// loadVpnGateProbeCache reads the whole cache by node id. A missing
// table (database from before this feature, not yet migrated) reads
// as an empty cache rather than an error.
func loadVpnGateProbeCache(db *gorm.DB) map[string]model.VpnGateProbeState {
	cache := map[string]model.VpnGateProbeState{}
	if db == nil || !db.Migrator().HasTable(&model.VpnGateProbeState{}) {
		return cache
	}
	var rows []model.VpnGateProbeState
	if err := db.Find(&rows).Error; err != nil {
		logger.Warning("vpngate probe: load cache: ", err)
		return cache
	}
	for _, row := range rows {
		cache[row.NodeID] = row
	}
	return cache
}

// vpnGateProbeHealth renders a cache row as API health, marking it
// stale once older than twice the probe interval (the default
// interval when the schedule is off, so an old measurement is still
// labelled old rather than current).
func vpnGateProbeHealth(row model.VpnGateProbeState, cfg *VpnGateConfig, now time.Time) VpnGateHealth {
	interval := cfg.ProbeIntervalMinutes
	if interval <= 0 {
		interval = vpnGateDefaultProbeIntervalMinutes
	}
	health := VpnGateHealth{
		State:           row.State,
		Category:        row.Category,
		ExitIP:          row.ExitIP,
		LatencyMs:       row.LatencyMs,
		Error:           row.Error,
		PendingFailures: row.PendingFailures,
	}
	if row.State == VpnGateHealthReady && row.PendingFailures > 0 {
		health.Error = "单次探测失败，待复测确认"
	}
	if row.LastCheck > 0 {
		health.LastCheck = time.Unix(row.LastCheck, 0).UTC().Format(time.RFC3339)
		health.Stale = now.Unix()-row.LastCheck > int64(2*interval)*60
	} else {
		health.Stale = true
	}
	return health
}

// vpnGateNodeHealth is a pool node's reported health: live registry
// for a materialised node, else the persisted probe cache, else
// unknown. A materialised node whose live state is unknown (core
// stopped, not yet checked) falls back to its cache row, so a restart
// still shows the last measured state, marked stale when old.
func vpnGateNodeHealth(nodeID, materialisedTag string, cache map[string]model.VpnGateProbeState, cfg *VpnGateConfig, now time.Time) VpnGateHealth {
	if materialisedTag != "" {
		if health := vpnGateHealthSnapshot(materialisedTag); health.State != VpnGateHealthUnknown {
			return health
		}
	}
	if row, ok := cache[nodeID]; ok {
		return vpnGateProbeHealth(row, cfg, now)
	}
	return VpnGateHealth{State: VpnGateHealthUnknown}
}

// vpnGateMaterialisedNodeTags maps node id -> endpoint tag for every
// pool node with a stored managed endpoint: the exit group's selected
// rows (their pool tag) and per-client pins (the node_id their
// endpoint ext carries). An endpoint row is the evidence; a selected
// row whose endpoint was torn down (pool disabled, warp-free gone)
// maps nothing.
func vpnGateMaterialisedNodeTags(nodes []model.VpnGateNode, endpoints []model.Endpoint) map[string]string {
	byTag := map[string]model.Endpoint{}
	for _, endpoint := range endpoints {
		byTag[endpoint.Tag] = endpoint
	}
	tags := map[string]string{}
	for _, node := range nodes {
		if node.Tag == "" {
			continue
		}
		if endpoint, ok := byTag[node.Tag]; ok && vpnGateManagedEndpoint(endpoint) {
			tags[vpnGateNodeID(node)] = node.Tag
		}
	}
	for _, endpoint := range endpoints {
		if !vpnGateUserManagedEndpoint(endpoint) {
			continue
		}
		var ext struct {
			NodeID string `json:"node_id"`
		}
		if len(endpoint.Ext) > 0 && json.Unmarshal(endpoint.Ext, &ext) == nil && ext.NodeID != "" {
			if _, taken := tags[ext.NodeID]; !taken {
				tags[ext.NodeID] = endpoint.Tag
			}
		}
	}
	return tags
}

// recordVpnGateProbeCacheForTag persists a monitor/test observation of
// a materialised endpoint into the probe cache, resolving the tag to
// its node. Unknown tags (a group tag whose node left the pool) record
// nothing.
func recordVpnGateProbeCacheForTag(tag, category, exitIP string, latency int, errText string) {
	recordVpnGateProbeCacheForTagCounted(tag, category, exitIP, latency, errText, false)
}

func recordVpnGateProbeCacheForTagCounted(tag, category, exitIP string, latency int, errText string, countFailure bool) {
	db := database.GetDB()
	if db == nil || tag == "" || !db.Migrator().HasTable(&model.VpnGateProbeState{}) {
		return
	}
	nodeID, country, ok := vpnGateNodeForTag(db, tag)
	if !ok {
		return
	}
	storeVpnGateProbeState(vpnGateProbeResult{
		nodeID: nodeID, country: country, category: category,
		exitIP: exitIP, latency: latency, errText: errText,
		countFailure: countFailure,
	})
}

// vpnGateNodeForTag resolves a materialised endpoint tag to its pool
// node id and country: per-client endpoints carry the node id in ext,
// group endpoints are named by the selected pool row's tag.
func vpnGateNodeForTag(db *gorm.DB, tag string) (nodeID, country string, ok bool) {
	var endpoint model.Endpoint
	if err := db.Where("tag = ?", tag).Limit(1).Find(&endpoint).Error; err != nil || endpoint.Tag != tag {
		return "", "", false
	}
	if vpnGateUserManagedEndpoint(endpoint) {
		var ext struct {
			NodeID string `json:"node_id"`
		}
		if len(endpoint.Ext) == 0 || json.Unmarshal(endpoint.Ext, &ext) != nil || ext.NodeID == "" {
			return "", "", false
		}
		nodeID = ext.NodeID
	}
	if db.Migrator().HasTable(&model.VpnGateNode{}) {
		var nodes []model.VpnGateNode
		if err := db.Select("hostname", "ip", "country_short", "tag").Find(&nodes).Error; err == nil {
			for _, node := range nodes {
				if nodeID != "" && vpnGateNodeID(node) == nodeID {
					return nodeID, node.CountryShort, true
				}
				if nodeID == "" && node.Tag == tag {
					return vpnGateNodeID(node), node.CountryShort, true
				}
			}
		}
	}
	if nodeID != "" {
		// Pinned node left the pool: the pin's recorded country is
		// the fallback, so its last state still caches under the
		// right country.
		var mappings []model.ClientExit
		if db.Migrator().HasTable(&model.ClientExit{}) &&
			db.Where("exit = ?", ClientExitNodePrefix+nodeID).Find(&mappings).Error == nil {
			for _, mapping := range mappings {
				if mapping.Country != "" {
					return nodeID, mapping.Country, true
				}
			}
		}
		return nodeID, "", true
	}
	return "", "", false
}

// --- schedule ----------------------------------------------------------------

// vpnGateProbeScheduleTick starts a scheduled run when one is due:
// pool enabled, interval on, the last start at least an interval ago
// (or never), and neither a refresh nor another run in progress -- a
// due probe waits for the refresh instead of overlapping it, and the
// next tick after the refresh starts it. With no country selected the
// run is the capped whole-pool sweep, the same target rule as a
// manual start. Refused starts (core down, warp-free missing) retry
// after a minute rather than on every monitor tick.
func vpnGateProbeScheduleTick(now time.Time) {
	if vpnGateRefreshActive.Load() || vpnGateRestarting.Load() || now.Before(vpnGateProbeScheduleRetry) {
		return
	}
	vpnGateProbeMu.Lock()
	running := vpnGateProbeCurrent != nil && vpnGateProbeCurrent.status.Running
	vpnGateProbeMu.Unlock()
	if running {
		return
	}
	cfg, err := (&VpnGateService{}).GetVpnGateConfig()
	if err != nil || !cfg.Enabled || cfg.ProbeIntervalMinutes <= 0 {
		return
	}
	db := database.GetDB()
	if db == nil {
		return
	}
	if value, ok, err := vpnGateSetting(db, settingVpnGateProbeLastStart); err == nil && ok {
		if last, err := strconv.ParseInt(value, 10, 64); err == nil && last > 0 &&
			now.Unix() < last+int64(cfg.ProbeIntervalMinutes)*60 {
			return
		}
	}
	if _, err := startVpnGateProbe(true, nil); err != nil {
		logger.Warning("vpngate probe: scheduled start refused: ", err)
		vpnGateProbeScheduleRetry = now.Add(time.Minute)
	}
}

// vpnGateProbeRunning reports whether a batch is in flight (tests and
// coordination checks).
func vpnGateProbeRunning() bool {
	vpnGateProbeMu.Lock()
	defer vpnGateProbeMu.Unlock()
	return vpnGateProbeCurrent != nil && vpnGateProbeCurrent.status.Running
}
