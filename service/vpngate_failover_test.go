package service

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/alireza0/s-ui/core"
	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
)

// Same-country failover tests: death judgement with debounce, the
// candidate choice, fail-closed with an alert when there is nothing
// to move to (or auto_failover is off), the recorded switch, and the
// offline-after-refresh path for client pins and the manual pick.

var (
	failoverDead      = probeFixtureNode{"vpn-jp-dead", "203.0.113.11", "JP", 10}
	failoverCandidate = probeFixtureNode{"vpn-jp-good", "203.0.113.12", "JP", 20}
	failoverOtherJP   = probeFixtureNode{"vpn-jp-other", "203.0.113.13", "JP", 30}
	failoverKR        = probeFixtureNode{"vpn-kr-good", "203.0.113.21", "KR", 5}
)

// pinClientToDead seeds the pool, pins alice to the dead JP node and
// returns her endpoint tag. The candidate's probe cache is the
// caller's to seed.
func pinClientToDead(t *testing.T, autoFailover bool) string {
	t.Helper()
	seedProbePool(t, []string{"JP"}, autoFailover,
		[]probeFixtureNode{failoverDead, failoverCandidate, failoverOtherJP, failoverKR})
	addClientRow(t, "alice")
	if _, err := (&ClientExitService{}).SetClientExit("alice",
		ClientExitNodePrefix+failoverDead.id()); err != nil {
		t.Fatal(err)
	}
	var mapping model.ClientExit
	database.GetDB().Where("client_name = ?", "alice").First(&mapping)
	if mapping.Country != "JP" {
		t.Fatalf("pin country recorded = %q, want JP", mapping.Country)
	}
	return vpnGateUserEndpointTag(failoverDead.id())
}

func clientMapping(t *testing.T, name string) model.ClientExit {
	t.Helper()
	var mapping model.ClientExit
	if err := database.GetDB().Where("client_name = ?", name).First(&mapping).Error; err != nil {
		t.Fatal(err)
	}
	return mapping
}

// killByEgressFailures drives n consecutive failed exit-IP probes
// through the health registry for tag.
func killByEgressFailures(tag string, n int) {
	for i := 0; i < n; i++ {
		recordVpnGateProbe(tag, core.ExitIPResult{Error: "dial tcp: i/o timeout"})
	}
}

func TestVpnGateFailoverCandidateChoice(t *testing.T) {
	rows := []probeFixtureNode{
		failoverDead,
		{"vpn-jp-slow", "203.0.113.14", "JP", 40},
		failoverCandidate, // JP ok 100ms: the winner
		{"vpn-jp-pinned", "203.0.113.15", "JP", 15},
		{"vpn-jp-stale", "203.0.113.16", "JP", 16},
		{"vpn-jp-auth", "203.0.113.17", "JP", 17},
		failoverKR, // faster, wrong country
	}
	seedProbePool(t, []string{"JP"}, true, rows)
	seedProbeCache(t, rows[1].id(), "JP", VpnGateTestOK, 300, time.Minute)
	seedProbeCache(t, failoverCandidate.id(), "JP", VpnGateTestOK, 100, time.Minute)
	seedProbeCache(t, rows[3].id(), "JP", VpnGateTestOK, 50, time.Minute)
	seedProbeCache(t, rows[4].id(), "JP", VpnGateTestOK, 10, time.Hour) // stale
	seedProbeCache(t, rows[5].id(), "JP", VpnGateTestAuthFailed, 0, time.Minute)
	seedProbeCache(t, failoverKR.id(), "KR", VpnGateTestOK, 10, time.Minute)

	cfg, _ := (&VpnGateService{}).GetVpnGateConfig()
	exclude := map[string]bool{rows[3].id(): true} // another employee's node
	got, ok := pickVpnGateFailoverCandidate(database.GetDB(), "JP",
		failoverDead.id(), exclude, cfg, time.Now())
	if !ok || vpnGateNodeID(got) != failoverCandidate.id() {
		t.Fatalf("candidate = %v/%v, want %s (lowest fresh same-country latency, "+
			"not pinned, not stale, not KR)", vpnGateNodeID(got), ok, failoverCandidate.id())
	}
	// No JP candidate at all: not ok, never the KR node.
	if _, ok := pickVpnGateFailoverCandidate(database.GetDB(), "ZZ",
		failoverDead.id(), nil, cfg, time.Now()); ok {
		t.Fatal("candidate found for a country with no nodes")
	}
}

// Death needs two consecutive failures: one changes nothing, the
// second (through the monitor check) moves the pin, records the
// switch, and the exit never moves back when the old node recovers.
func TestVpnGateClientFailoverAfterTwoFailures(t *testing.T) {
	tag := pinClientToDead(t, true)
	seedProbeCache(t, failoverCandidate.id(), "JP", VpnGateTestOK, 100, time.Minute)
	seedProbeCache(t, failoverOtherJP.id(), "JP", VpnGateTestOK, 300, time.Minute)
	seedProbeCache(t, failoverKR.id(), "KR", VpnGateTestOK, 10, time.Minute)

	probe := newFakeVpnGateProbe()
	probe.status[tag] = readyStatus()
	probe.exit[tag] = core.ExitIPResult{Error: "dial tcp: i/o timeout"}
	useFakeVpnGateProbe(t, probe)

	killByEgressFailures(tag, 1)
	if vpnGateAttemptFailover(tag, "egress failing") {
		t.Fatal("failover after only one failure")
	}
	if got := clientMapping(t, "alice").Exit; got != ClientExitNodePrefix+failoverDead.id() {
		t.Fatalf("pin moved early: %s", got)
	}

	// Second failure through the monitor check: an assigned exit
	// is probed every tick, so no throttle aging is needed, but
	// age last_check anyway to keep the step explicit.
	entry := vpnGateHealthEntryFor(tag)
	vpnGateHealthMu.Lock()
	entry.health.LastCheck = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	vpnGateHealthMu.Unlock()
	vpnGateCheckTag(context.Background(), tag)

	mapping := clientMapping(t, "alice")
	if mapping.Exit != ClientExitNodePrefix+failoverCandidate.id() {
		t.Fatalf("pin after death = %s, want candidate %s", mapping.Exit, failoverCandidate.id())
	}
	if mapping.Country != "JP" || mapping.FailoverAlert != "" {
		t.Fatalf("mapping after switch = %+v", mapping)
	}
	// Endpoint materialised for the new node, old one gone.
	tags := endpointTags(t)
	if _, ok := tags[vpnGateUserEndpointTag(failoverCandidate.id())]; !ok {
		t.Fatalf("candidate endpoint not materialised: %v", tags)
	}
	if _, ok := tags[tag]; ok {
		t.Fatalf("dead node endpoint still materialised: %v", tags)
	}
	// History + API shape.
	exits, err := (&ClientExitService{}).GetClientExits()
	if err != nil {
		t.Fatal(err)
	}
	if exits.Exits["alice"] != ClientExitNodePrefix+failoverCandidate.id() {
		t.Fatalf("exits = %v", exits.Exits)
	}
	current := exits.Current["alice"]
	if current.NodeID != failoverCandidate.id() || current.Country != "JP" || current.Alert != "" {
		t.Fatalf("current = %+v", current)
	}
	last := exits.LastSwitch["alice"]
	if last == nil || last.From != failoverDead.id() || last.To != failoverCandidate.id() ||
		last.At == "" || !strings.Contains(last.Reason, "judged dead") {
		t.Fatalf("last_switch = %+v", last)
	}

	// The old node recovering never switches back.
	recordVpnGateProbe(tag, core.ExitIPResult{OK: true, IP: "203.0.113.11", Delay: 10})
	vpnGateFailoverSweep()
	if got := clientMapping(t, "alice").Exit; got != ClientExitNodePrefix+failoverCandidate.id() {
		t.Fatalf("pin switched back on recovery: %s", got)
	}
}

// Terminal failure after a rebuild judges the node dead at once --
// the manual selection moves and the pool status reports the switch.
func TestVpnGateManualFailoverTerminalAfterRebuild(t *testing.T) {
	seedProbePool(t, []string{"JP"}, true,
		[]probeFixtureNode{failoverDead, failoverCandidate, failoverKR})
	seedProbeCache(t, failoverCandidate.id(), "JP", VpnGateTestOK, 100, time.Minute)
	seedProbeCache(t, failoverKR.id(), "KR", VpnGateTestOK, 10, time.Minute)
	svc := &VpnGateService{}
	if _, err := svc.SetVpnGateSelection("manual", failoverDead.id()); err != nil {
		t.Fatal(err)
	}

	probe := newFakeVpnGateProbe()
	probe.status["vpngate-jp-1"] = core.EndpointStatus{
		Found: true, IsOpenVPN: true, State: "error", Error: "authentication failed",
	}
	useFakeVpnGateProbe(t, probe)
	// As if the monitor already rebuilt this endpoint once and the
	// fresh instance failed terminally again.
	entry := vpnGateHealthEntryFor("vpngate-jp-1")
	vpnGateHealthMu.Lock()
	entry.rebuiltSinceReady = true
	vpnGateHealthMu.Unlock()

	vpnGateCheckTag(context.Background(), "vpngate-jp-1")

	pool, err := svc.GetVpnGatePool()
	if err != nil {
		t.Fatal(err)
	}
	if pool.Selection.Mode != "manual" || pool.Selection.NodeID != failoverCandidate.id() ||
		!pool.Selection.Online {
		t.Fatalf("selection after failover = %+v", pool.Selection)
	}
	if pool.Selection.LastSwitch == nil ||
		pool.Selection.LastSwitch.From != failoverDead.id() ||
		pool.Selection.LastSwitch.To != failoverCandidate.id() {
		t.Fatalf("selection last_switch = %+v", pool.Selection.LastSwitch)
	}
	if len(pool.Selected) != 1 || pool.Selected[0].ID != failoverCandidate.id() {
		t.Fatalf("selected after failover = %+v", pool.Selected)
	}
}

// No usable same-country node: the pin stays, fails closed, and the
// alert says why. The KR node is never substituted.
func TestVpnGateFailoverNoCandidateFailsClosed(t *testing.T) {
	tag := pinClientToDead(t, true)
	seedProbeCache(t, failoverKR.id(), "KR", VpnGateTestOK, 10, time.Minute)
	seedProbeCache(t, failoverCandidate.id(), "JP", VpnGateTestTimeout, 0, time.Minute)
	useFakeVpnGateProbe(t, newFakeVpnGateProbe())

	killByEgressFailures(tag, 3)
	if vpnGateAttemptFailover(tag, "egress failing") {
		t.Fatal("failover reported a switch with no same-country candidate")
	}
	mapping := clientMapping(t, "alice")
	if mapping.Exit != ClientExitNodePrefix+failoverDead.id() {
		t.Fatalf("pin moved without a candidate: %s", mapping.Exit)
	}
	if !strings.Contains(mapping.FailoverAlert, "no usable same-country (JP)") ||
		!strings.Contains(mapping.FailoverAlert, "fails closed") {
		t.Fatalf("alert = %q", mapping.FailoverAlert)
	}
	exits, err := (&ClientExitService{}).GetClientExits()
	if err != nil {
		t.Fatal(err)
	}
	if exits.Current["alice"].Alert == "" || exits.Health["alice"].State != VpnGateHealthFailed {
		t.Fatalf("current/health = %+v / %+v", exits.Current["alice"], exits.Health["alice"])
	}
	if exits.LastSwitch["alice"] != nil {
		t.Fatalf("last_switch recorded without a switch: %+v", exits.LastSwitch["alice"])
	}
	// The dead node's endpoint stays materialised (rebuild may revive
	// it); nothing routes direct or cross-country.
	if _, ok := endpointTags(t)[tag]; !ok {
		t.Fatal("dead pin endpoint removed while failing closed")
	}
}

// auto_failover off: death is reported, the pin does not move.
func TestVpnGateFailoverDisabledFailsClosed(t *testing.T) {
	tag := pinClientToDead(t, false)
	seedProbeCache(t, failoverCandidate.id(), "JP", VpnGateTestOK, 100, time.Minute)
	useFakeVpnGateProbe(t, newFakeVpnGateProbe())

	killByEgressFailures(tag, 3)
	if vpnGateAttemptFailover(tag, "egress failing") {
		t.Fatal("failover switched with auto_failover off")
	}
	mapping := clientMapping(t, "alice")
	if mapping.Exit != ClientExitNodePrefix+failoverDead.id() {
		t.Fatalf("pin moved with auto_failover off: %s", mapping.Exit)
	}
	if !strings.Contains(mapping.FailoverAlert, "auto_failover is off") {
		t.Fatalf("alert = %q", mapping.FailoverAlert)
	}
}

// A pin whose node leaves the pool on refresh moves to the best
// same-country node; the switch is recorded with that reason.
func TestVpnGateOfflinePinFailoverOnRefresh(t *testing.T) {
	pinClientToDead(t, true)
	seedProbeCache(t, failoverCandidate.id(), "JP", VpnGateTestOK, 100, time.Minute)

	// Refresh list without the dead node.
	body := vpnGateFixtureCSV(t, []vpnGateFixtureRow{
		{failoverCandidate.host, failoverCandidate.ip, "20", "10000000", "Japan", "JP",
			"Example Fiber", vpnGateTestConfig(t, failoverCandidate.ip, "")},
		{failoverKR.host, failoverKR.ip, "5", "10000000", "Korea", "KR",
			"Example Fiber", vpnGateTestConfig(t, failoverKR.ip, "")},
	})
	vpnGateFetch = func(ctx context.Context) ([]byte, error) { return body, nil }

	if _, err := (&VpnGateService{}).RefreshVpnGate(context.Background()); err != nil {
		t.Fatal(err)
	}
	mapping := clientMapping(t, "alice")
	if mapping.Exit != ClientExitNodePrefix+failoverCandidate.id() {
		t.Fatalf("offline pin after refresh = %s, want candidate", mapping.Exit)
	}
	exits, err := (&ClientExitService{}).GetClientExits()
	if err != nil {
		t.Fatal(err)
	}
	if exits.Offline["alice"] {
		t.Fatal("pin still offline after failover")
	}
	last := exits.LastSwitch["alice"]
	if last == nil || !strings.Contains(last.Reason, "left the pool") {
		t.Fatalf("last_switch = %+v", last)
	}
	if _, ok := endpointTags(t)[vpnGateUserEndpointTag(failoverCandidate.id())]; !ok {
		t.Fatal("candidate endpoint not materialised after offline failover")
	}
}

// The manual pick leaving the pool on refresh moves the same way.
func TestVpnGateOfflineManualFailoverOnRefresh(t *testing.T) {
	seedProbePool(t, []string{"JP"}, true,
		[]probeFixtureNode{failoverDead, failoverCandidate})
	seedProbeCache(t, failoverCandidate.id(), "JP", VpnGateTestOK, 100, time.Minute)
	svc := &VpnGateService{}
	if _, err := svc.SetVpnGateSelection("manual", failoverDead.id()); err != nil {
		t.Fatal(err)
	}
	body := vpnGateFixtureCSV(t, []vpnGateFixtureRow{
		{failoverCandidate.host, failoverCandidate.ip, "20", "10000000", "Japan", "JP",
			"Example Fiber", vpnGateTestConfig(t, failoverCandidate.ip, "")},
	})
	vpnGateFetch = func(ctx context.Context) ([]byte, error) { return body, nil }

	pool, err := svc.RefreshVpnGate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if pool.Selection.NodeID != failoverCandidate.id() || !pool.Selection.Online {
		t.Fatalf("selection after offline failover = %+v", pool.Selection)
	}
	if pool.Selection.LastSwitch == nil ||
		!strings.Contains(pool.Selection.LastSwitch.Reason, "left the pool") {
		t.Fatalf("selection last_switch = %+v", pool.Selection.LastSwitch)
	}
}

// While a batch probe is running, failover cancels it and switches
// now: deferring left a dead pinned exit unswitched past its
// deadline for as long as probing ran. A cancelled run writes no
// failure cache, so the core restart cannot record probe deaths.
func TestVpnGateFailoverCancelsProbeAndSwitches(t *testing.T) {
	tag := pinClientToDead(t, true)
	seedProbeCache(t, failoverCandidate.id(), "JP", VpnGateTestOK, 100, time.Minute)
	useFakeVpnGateProbe(t, newFakeVpnGateProbe())
	killByEgressFailures(tag, 3)

	cancelled := false
	done := make(chan struct{})
	vpnGateProbeMu.Lock()
	vpnGateProbeCurrent = &vpnGateProbeRun{
		status: VpnGateProbeStatus{Running: true, Total: 4},
		cancel: func() { cancelled = true; close(done) },
		done:   done,
	}
	vpnGateProbeMu.Unlock()
	if !vpnGateAttemptFailover(tag, "egress failing") {
		t.Fatal("failover did not switch while a probe run was in progress")
	}
	if !cancelled {
		t.Fatal("batch probe was not cancelled for the switch")
	}
	if got := clientMapping(t, "alice").Exit; got != ClientExitNodePrefix+failoverCandidate.id() {
		t.Fatalf("pin after failover during probe = %s", got)
	}
	vpnGateProbeMu.Lock()
	vpnGateProbeCurrent = nil
	vpnGateProbeMu.Unlock()
}
