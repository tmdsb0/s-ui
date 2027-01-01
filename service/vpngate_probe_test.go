package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alireza0/s-ui/core"
	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
)

// Batch probe + same-country failover tests. All nodes are synthetic
// (documentation IPs, generated certificates via vpnGateTestConfig)
// and every tunnel is the scripted fakeVpnGateProbe.

type probeFixtureNode struct {
	host, ip, country string
	ping              int
}

func (n probeFixtureNode) id() string { return n.host + "|" + n.ip }

// seedProbePool stores a pool, a warp-free object and the config, the
// state a probe run or failover starts from. The core is the fake
// probe the caller installs with useFakeVpnGateProbe.
func seedProbePool(t *testing.T, countries []string, autoFailover bool, rows []probeFixtureNode) []model.VpnGateNode {
	t.Helper()
	initVpnGateTestDB(t)
	resetVpnGateProbeState(t)
	svc := &VpnGateService{}
	if _, err := svc.SetVpnGateConfig(VpnGateConfig{
		Enabled: true, Countries: countries, Limit: 8, RefreshHours: 6,
		ProbeIntervalMinutes: 15, AutoFailover: autoFailover,
	}); err != nil {
		t.Fatal(err)
	}
	db := database.GetDB()
	warp := &model.Endpoint{Type: "warp-free", Tag: FreeNodeTag, Options: json.RawMessage(`{}`)}
	if err := db.Create(warp).Error; err != nil {
		t.Fatal(err)
	}
	nodes := make([]model.VpnGateNode, 0, len(rows))
	for _, row := range rows {
		nodes = append(nodes, model.VpnGateNode{
			Hostname: row.host, IP: row.ip, CountryShort: row.country,
			CountryLong: row.country, Ping: row.ping, Speed: 10000000,
			Class: VpnGateClassResidential, Operator: "Example Fiber",
			OpenVPNConfig: vpnGateTestConfig(t, row.ip, ""),
			FetchedAt:     time.Now().Unix(),
		})
	}
	if err := db.Create(&nodes).Error; err != nil {
		t.Fatal(err)
	}
	return nodes
}

func resetVpnGateProbeState(t *testing.T) {
	t.Helper()
	// Production pacing (2.5s stagger) would make every batch test
	// crawl; the pacing itself is asserted in its own test.
	oldStagger := vpnGateProbeStagger
	vpnGateProbeStagger = 0
	t.Cleanup(func() { vpnGateProbeStagger = oldStagger })
	cancelVpnGateProbeAndWait(5 * time.Second)
	vpnGateProbeMu.Lock()
	vpnGateProbeCurrent = nil
	vpnGateProbeMu.Unlock()
	vpnGateProbeScheduleRetry = time.Time{}
	vpnGateHealthMu.Lock()
	vpnGateHealthByTag = map[string]*vpnGateHealthEntry{}
	vpnGateHealthMu.Unlock()
	t.Cleanup(func() {
		cancelVpnGateProbeAndWait(5 * time.Second)
		vpnGateProbeMu.Lock()
		vpnGateProbeCurrent = nil
		vpnGateProbeMu.Unlock()
	})
}

func waitProbeFinished(t *testing.T) *VpnGateProbeStatus {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		status, err := (&VpnGateService{}).GetVpnGateProbe()
		if err != nil {
			t.Fatal(err)
		}
		if !status.Running && status.FinishedAt != "" {
			return status
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("probe run did not finish")
	return nil
}

func seedProbeCache(t *testing.T, nodeID, country, category string, latency int, age time.Duration) {
	t.Helper()
	state := VpnGateHealthFailed
	exitIP := ""
	if category == VpnGateTestOK {
		state = VpnGateHealthReady
		exitIP = "203.0.113.200"
	}
	row := model.VpnGateProbeState{
		NodeID: nodeID, CountryShort: country, State: state, Category: category,
		ExitIP: exitIP, LatencyMs: latency,
		LastCheck: time.Now().Add(-age).Unix(),
	}
	if category != VpnGateTestOK {
		row.Error = "scripted " + category
	}
	if err := database.GetDB().Create(&row).Error; err != nil {
		t.Fatal(err)
	}
}

func TestVpnGateProbeConfigDefaultsAndValidation(t *testing.T) {
	initVpnGateTestDB(t)
	svc := &VpnGateService{}
	cfg, err := svc.GetVpnGateConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ProbeIntervalMinutes != 15 || !cfg.AutoFailover {
		t.Fatalf("default probe config = %+v, want 15m + auto_failover on", cfg)
	}
	saved, err := svc.SetVpnGateConfig(VpnGateConfig{
		Enabled: true, Limit: 8, RefreshHours: 6,
		ProbeIntervalMinutes: 0, AutoFailover: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if saved.ProbeIntervalMinutes != 0 || saved.AutoFailover {
		t.Fatalf("saved = %+v", saved)
	}
	cfg, err = svc.GetVpnGateConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ProbeIntervalMinutes != 0 || cfg.AutoFailover {
		t.Fatalf("stored probe config = %+v, want off/off", cfg)
	}
	for _, bad := range []int{-1, 1441} {
		if _, err := svc.SetVpnGateConfig(VpnGateConfig{
			Limit: 8, RefreshHours: 6, ProbeIntervalMinutes: bad,
		}); err == nil {
			t.Fatalf("probe interval %d accepted", bad)
		}
	}
}

func TestVpnGateProbeTargets(t *testing.T) {
	var nodes []model.VpnGateNode
	for i := 0; i < 70; i++ {
		nodes = append(nodes, model.VpnGateNode{
			Hostname: fmt.Sprintf("vpn-jp-%02d", i), IP: fmt.Sprintf("203.0.113.%d", i+1),
			CountryShort: "JP", Ping: i + 1, Class: VpnGateClassResidential,
		})
	}
	nodes = append(nodes, model.VpnGateNode{
		Hostname: "vpn-kr-1", IP: "203.0.113.250", CountryShort: "KR",
		Ping: 1, Class: VpnGateClassResidential,
	})

	// Selected country: every JP node, no cap, no KR.
	targets, truncated := vpnGateProbeTargets(nodes, &VpnGateConfig{Countries: []string{"JP"}})
	if len(targets) != 70 || truncated {
		t.Fatalf("JP targets = %d truncated=%v, want 70/false", len(targets), truncated)
	}
	// No country selected: whole pool capped at 60, truncated.
	targets, truncated = vpnGateProbeTargets(nodes, &VpnGateConfig{})
	if len(targets) != 60 || !truncated {
		t.Fatalf("unfiltered targets = %d truncated=%v, want 60/true", len(targets), truncated)
	}
	// Small pool, no country: everything, not truncated.
	targets, truncated = vpnGateProbeTargets(nodes[:5], &VpnGateConfig{})
	if len(targets) != 5 || truncated {
		t.Fatalf("small targets = %d truncated=%v, want 5/false", len(targets), truncated)
	}
}

// The batch really dials each selected-country node through a
// temporary endpoint, at most two at a time, retries the failures
// sequentially, classifies the outcomes, persists them, and leaves
// no temporary endpoint or DB row behind.
func TestVpnGateBatchProbeProgressCacheAndCleanup(t *testing.T) {
	rows := []probeFixtureNode{
		{"vpn-jp-ok1", "203.0.113.11", "JP", 10},
		{"vpn-jp-ok2", "203.0.113.12", "JP", 20},
		{"vpn-jp-ok3", "203.0.113.13", "JP", 30},
		{"vpn-jp-ok4", "203.0.113.14", "JP", 40},
		{"vpn-jp-timeout", "203.0.113.15", "JP", 50},
		{"vpn-jp-auth", "203.0.113.16", "JP", 60},
		{"vpn-kr-ok", "203.0.113.21", "KR", 5},
	}
	seedProbePool(t, []string{"JP"}, true, rows)

	probe := newFakeVpnGateProbe()
	var inFlight, maxInFlight atomic.Int32
	timeoutTag := vpnGateProbeEndpointTag(rows[4].id())
	authTag := vpnGateProbeEndpointTag(rows[5].id())
	var capturedConfig []byte
	probe.addHook = func(tag string, config []byte) {
		probe.mu.Lock()
		if capturedConfig == nil {
			capturedConfig = append([]byte{}, config...)
		}
		probe.mu.Unlock()
	}
	probe.waitHook = func(ctx context.Context, tag string) (core.EndpointStatus, error) {
		cur := inFlight.Add(1)
		for {
			old := maxInFlight.Load()
			if cur <= old || maxInFlight.CompareAndSwap(old, cur) {
				break
			}
		}
		defer inFlight.Add(-1)
		time.Sleep(40 * time.Millisecond)
		switch tag {
		case timeoutTag:
			return core.EndpointStatus{Found: true, IsOpenVPN: true, State: "connecting"},
				core.ErrEndpointWaitTimeout
		case authTag:
			return core.EndpointStatus{Found: true, IsOpenVPN: true, State: "error",
					Error: "authentication failed"},
				&core.EndpointTerminalError{Reason: "authentication failed"}
		default:
			return readyStatus(), nil
		}
	}
	probe.exitHook = func(ctx context.Context, tag string) core.ExitIPResult {
		return core.ExitIPResult{OK: true, IP: "203.0.113.200", Delay: 123}
	}
	useFakeVpnGateProbe(t, probe)

	svc := &VpnGateService{}
	status, err := svc.StartVpnGateProbe(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !status.Running || status.Total != 6 || status.Truncated ||
		status.IntervalMinutes != 15 || !status.AutoFailover || status.StartedAt == "" {
		t.Fatalf("start status = %+v", status)
	}
	// Idempotent second start returns the same run.
	again, err := svc.StartVpnGateProbe(nil)
	if err != nil || again.Total != 6 {
		t.Fatalf("second start = %+v, %v", again, err)
	}
	finished := waitProbeFinished(t)
	// 6 first-round attempts + 2 sequential retries (timeout, auth).
	if finished.Total != 8 || finished.Done != 8 || finished.RetryTotal != 2 ||
		finished.RetryDone != 2 || finished.Phase != "done" ||
		finished.Cancelled || finished.FinishedAt == "" {
		t.Fatalf("finished = %+v", finished)
	}
	if got := maxInFlight.Load(); got > int32(vpnGateProbeConcurrency) || got < 2 {
		t.Fatalf("max concurrency = %d, want 2..%d", got, vpnGateProbeConcurrency)
	}

	// Temporary endpoints: six first-round + two retry, all removed,
	// none in the DB.
	probe.mu.Lock()
	added, removed := append([]string{}, probe.added...), append([]string{}, probe.removed...)
	probe.mu.Unlock()
	if len(added) != 8 || len(removed) != 8 {
		t.Fatalf("temp endpoints added=%v removed=%v", added, removed)
	}
	var endpointCount int64
	database.GetDB().Model(&model.Endpoint{}).Count(&endpointCount)
	if endpointCount != 1 { // warp-free only
		t.Fatalf("endpoint rows = %d, want only warp-free", endpointCount)
	}
	// The temporary endpoint is built like a materialised one.
	for _, want := range []string{`"detour":"warp-free"`, `"auth_retry":"nointeract"`, `"mtu":1400`} {
		if !strings.Contains(string(capturedConfig), want) {
			t.Fatalf("probe endpoint config missing %s: %s", want, capturedConfig)
		}
	}

	// Persisted cache + pool health merge.
	cache := loadVpnGateProbeCache(database.GetDB())
	if len(cache) != 6 {
		t.Fatalf("cache rows = %d, want 6 (KR not probed)", len(cache))
	}
	if row := cache[rows[0].id()]; row.Category != VpnGateTestOK || row.ExitIP != "203.0.113.200" || row.LatencyMs != 123 {
		t.Fatalf("ok cache row = %+v", row)
	}
	if row := cache[rows[4].id()]; row.Category != VpnGateTestTimeout || row.State != VpnGateHealthFailed ||
		row.Error != "握手超时，复测仍超时" {
		t.Fatalf("timeout cache row = %+v", row)
	}
	if row := cache[rows[5].id()]; row.Category != VpnGateTestAuthFailed || row.Error != "认证被拒" {
		t.Fatalf("auth cache row = %+v", row)
	}
	pool, err := svc.GetVpnGatePool()
	if err != nil {
		t.Fatal(err)
	}
	if pool.Probe.Done != 8 || pool.Probe.Running {
		t.Fatalf("pool probe summary = %+v", pool.Probe)
	}
	healthByID := map[string]VpnGateHealth{}
	for _, node := range pool.Nodes {
		healthByID[node.ID] = node.Health
	}
	if h := healthByID[rows[0].id()]; h.State != VpnGateHealthReady || h.Category != VpnGateTestOK || h.Stale {
		t.Fatalf("ok node health = %+v", h)
	}
	if h := healthByID[rows[4].id()]; h.State != VpnGateHealthFailed || h.Category != VpnGateTestTimeout {
		t.Fatalf("timeout node health = %+v", h)
	}
	if h := healthByID[rows[6].id()]; h.State != VpnGateHealthUnknown {
		t.Fatalf("unprobed KR health = %+v, want unknown", h)
	}
	if pool.Config.ProbeIntervalMinutes != 15 || !pool.Config.AutoFailover {
		t.Fatalf("pool config = %+v", pool.Config)
	}
}

// Cancellation: in-flight attempts abandon, unstarted nodes are
// skipped, and no cancelled outcome overwrites the cache.
func TestVpnGateBatchProbeCancelAndConcurrency(t *testing.T) {
	var rows []probeFixtureNode
	for i := 0; i < 8; i++ {
		rows = append(rows, probeFixtureNode{
			fmt.Sprintf("vpn-jp-%d", i), fmt.Sprintf("203.0.113.%d", 11+i), "JP", 10 + i,
		})
	}
	seedProbePool(t, []string{"JP"}, true, rows)
	useFakeVpnGateProbe(t, newFakeVpnGateProbe())

	var inFlight, maxInFlight atomic.Int32
	oldFn := vpnGateProbeNodeFn
	vpnGateProbeNodeFn = func(ctx context.Context, node model.VpnGateNode, tag string) vpnGateProbeResult {
		cur := inFlight.Add(1)
		for {
			old := maxInFlight.Load()
			if cur <= old || maxInFlight.CompareAndSwap(old, cur) {
				break
			}
		}
		defer inFlight.Add(-1)
		<-ctx.Done()
		return vpnGateProbeResult{
			nodeID: vpnGateNodeID(node), country: node.CountryShort,
			category: VpnGateTestError, errText: ctx.Err().Error(),
		}
	}
	t.Cleanup(func() { vpnGateProbeNodeFn = oldFn })

	svc := &VpnGateService{}
	if _, err := svc.StartVpnGateProbe(nil); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for inFlight.Load() < int32(vpnGateProbeConcurrency) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := inFlight.Load(); got != int32(vpnGateProbeConcurrency) {
		t.Fatalf("in flight = %d, want %d", got, vpnGateProbeConcurrency)
	}
	if _, err := svc.CancelVpnGateProbe(); err != nil {
		t.Fatal(err)
	}
	finished := waitProbeFinished(t)
	if !finished.Cancelled || finished.Done != vpnGateProbeConcurrency {
		t.Fatalf("cancelled status = %+v", finished)
	}
	if got := maxInFlight.Load(); got != int32(vpnGateProbeConcurrency) {
		t.Fatalf("max concurrency = %d, want exactly %d", got, vpnGateProbeConcurrency)
	}
	if cache := loadVpnGateProbeCache(database.GetDB()); len(cache) != 0 {
		t.Fatalf("cancelled run wrote cache: %v", cache)
	}
}

// Cached state survives a restart (in-memory state cleared) and ages
// into stale past twice the probe interval.
func TestVpnGateProbeCacheStaleAndRestart(t *testing.T) {
	rows := []probeFixtureNode{
		{"vpn-jp-fresh", "203.0.113.11", "JP", 10},
		{"vpn-jp-stale", "203.0.113.12", "JP", 20},
	}
	seedProbePool(t, []string{"JP"}, true, rows)
	seedProbeCache(t, rows[0].id(), "JP", VpnGateTestOK, 100, 10*time.Minute)
	seedProbeCache(t, rows[1].id(), "JP", VpnGateTestOK, 90, 31*time.Minute)
	recordVpnGateProbeRun(VpnGateProbeStatus{
		Total: 2, Done: 2, StartedAt: "2027-01-01T00:00:00Z",
		FinishedAt: "2027-01-01T00:05:00Z",
	})

	// Simulate a panel restart: no in-memory run, no health registry,
	// no running core.
	resetVpnGateProbeState(t)
	pool, err := (&VpnGateService{}).GetVpnGatePool()
	if err != nil {
		t.Fatal(err)
	}
	healthByID := map[string]VpnGateHealth{}
	for _, node := range pool.Nodes {
		healthByID[node.ID] = node.Health
	}
	if h := healthByID[rows[0].id()]; h.State != VpnGateHealthReady || h.Stale || h.ExitIP == "" {
		t.Fatalf("fresh cached health after restart = %+v", h)
	}
	if h := healthByID[rows[1].id()]; h.State != VpnGateHealthReady || !h.Stale {
		t.Fatalf("stale cached health = %+v, want ready+stale", h)
	}
	probeStatus, err := (&VpnGateService{}).GetVpnGateProbe()
	if err != nil {
		t.Fatal(err)
	}
	if probeStatus.Running || probeStatus.Done != 2 || probeStatus.FinishedAt == "" {
		t.Fatalf("probe status after restart = %+v", probeStatus)
	}
}

// A materialised node with fresh live health is reused, not given a
// temporary endpoint.
func TestVpnGateBatchProbeReusesMaterialisedHealth(t *testing.T) {
	rows := []probeFixtureNode{
		{"vpn-jp-selected", "203.0.113.11", "JP", 10},
		{"vpn-jp-other", "203.0.113.12", "JP", 20},
	}
	seedProbePool(t, []string{"JP"}, true, rows)
	// Materialise the ranked-first node behind the group.
	svc := &VpnGateService{}
	cfg, _ := svc.GetVpnGateConfig()
	cfg.Limit = 1
	var nodes []model.VpnGateNode
	database.GetDB().Find(&nodes)
	applyVpnGateSelection(nodes, cfg)
	if _, err := svc.storeVpnGatePool(nodes, cfg, &vpnGateSelection{}, false); err != nil {
		t.Fatal(err)
	}

	probe := newFakeVpnGateProbe()
	probe.waitHook = func(ctx context.Context, tag string) (core.EndpointStatus, error) {
		return readyStatus(), nil
	}
	probe.exitHook = func(ctx context.Context, tag string) core.ExitIPResult {
		return core.ExitIPResult{OK: true, IP: "203.0.113.201", Delay: 50}
	}
	useFakeVpnGateProbe(t, probe)
	// Fresh live health for the materialised node.
	recordVpnGateProbe("vpngate-jp-1", core.ExitIPResult{OK: true, IP: "203.0.113.200", Delay: 77})

	if _, err := svc.StartVpnGateProbe(nil); err != nil {
		t.Fatal(err)
	}
	waitProbeFinished(t)
	probe.mu.Lock()
	added := append([]string{}, probe.added...)
	probe.mu.Unlock()
	if len(added) != 1 || added[0] != vpnGateProbeEndpointTag(rows[1].id()) {
		t.Fatalf("temporary endpoints = %v, want only the unmaterialised node", added)
	}
	cache := loadVpnGateProbeCache(database.GetDB())
	if row := cache[rows[0].id()]; row.Category != VpnGateTestOK || row.LatencyMs != 77 {
		t.Fatalf("materialised node cache = %+v, want reused live health", row)
	}
}

// The schedule: due starts, not-due / interval-off / refresh-active
// do not.
func TestVpnGateProbeScheduleTick(t *testing.T) {
	rows := []probeFixtureNode{{"vpn-jp-1", "203.0.113.11", "JP", 10}}
	seedProbePool(t, []string{"JP"}, true, rows)
	probe := newFakeVpnGateProbe()
	probe.waitHook = func(ctx context.Context, tag string) (core.EndpointStatus, error) {
		return readyStatus(), nil
	}
	probe.exitHook = func(ctx context.Context, tag string) core.ExitIPResult {
		return core.ExitIPResult{OK: true, IP: "203.0.113.200", Delay: 10}
	}
	useFakeVpnGateProbe(t, probe)
	now := time.Now()

	// Never probed: due immediately.
	vpnGateProbeScheduleTick(now)
	if !vpnGateProbeRunning() {
		t.Fatal("scheduled probe did not start when never probed")
	}
	waitProbeFinished(t)

	// Just probed: not due again inside the interval.
	resetVpnGateProbeState(t)
	vpnGateProbeScheduleTick(now.Add(time.Minute))
	if vpnGateProbeRunning() {
		t.Fatal("scheduled probe restarted inside the interval")
	}

	// Refresh in progress: due but must not overlap.
	vpnGateRefreshActive.Store(true)
	vpnGateProbeScheduleTick(now.Add(20 * time.Minute))
	vpnGateRefreshActive.Store(false)
	if vpnGateProbeRunning() {
		t.Fatal("scheduled probe overlapped a refresh")
	}

	// Interval off: never scheduled.
	svc := &VpnGateService{}
	cfg, _ := svc.GetVpnGateConfig()
	cfg.ProbeIntervalMinutes = 0
	if _, err := svc.SetVpnGateConfig(*cfg); err != nil {
		t.Fatal(err)
	}
	vpnGateProbeScheduleTick(now.Add(time.Hour))
	if vpnGateProbeRunning() {
		t.Fatal("scheduled probe ran with interval off")
	}
}

// Pacing defaults: two at a time, 2-3s stagger, 90s ready wait
// (outlasting the supervisor's 60s auth-retry backoff).
func TestVpnGateProbePacingDefaults(t *testing.T) {
	if vpnGateProbeConcurrency != 2 {
		t.Fatalf("concurrency = %d, want 2", vpnGateProbeConcurrency)
	}
	if vpnGateProbeStagger < 2*time.Second || vpnGateProbeStagger > 3*time.Second {
		t.Fatalf("stagger = %s, want 2-3s", vpnGateProbeStagger)
	}
	if vpnGateReadyWait != 90*time.Second || vpnGateProbeReadyWait != 90*time.Second {
		t.Fatalf("ready waits = %s/%s, want 90s", vpnGateReadyWait, vpnGateProbeReadyWait)
	}
}

// Starts are staggered and never more than two tunnels overlap.
func TestVpnGateProbeStaggerAndConcurrencyCap(t *testing.T) {
	var rows []probeFixtureNode
	for i := 0; i < 4; i++ {
		rows = append(rows, probeFixtureNode{
			fmt.Sprintf("vpn-jp-%d", i), fmt.Sprintf("203.0.113.%d", 11+i), "JP", 10 + i,
		})
	}
	seedProbePool(t, []string{"JP"}, true, rows)
	useFakeVpnGateProbe(t, newFakeVpnGateProbe())
	vpnGateProbeStagger = 60 * time.Millisecond

	var mu sync.Mutex
	var starts []time.Time
	var inFlight, maxInFlight atomic.Int32
	oldFn := vpnGateProbeNodeFn
	vpnGateProbeNodeFn = func(ctx context.Context, node model.VpnGateNode, tag string) vpnGateProbeResult {
		mu.Lock()
		starts = append(starts, time.Now())
		mu.Unlock()
		cur := inFlight.Add(1)
		for {
			old := maxInFlight.Load()
			if cur <= old || maxInFlight.CompareAndSwap(old, cur) {
				break
			}
		}
		defer inFlight.Add(-1)
		time.Sleep(150 * time.Millisecond)
		return vpnGateProbeResult{nodeID: vpnGateNodeID(node), country: "JP",
			category: VpnGateTestOK, exitIP: "203.0.113.200", latency: 10}
	}
	t.Cleanup(func() { vpnGateProbeNodeFn = oldFn })

	if _, err := (&VpnGateService{}).StartVpnGateProbe(nil); err != nil {
		t.Fatal(err)
	}
	finished := waitProbeFinished(t)
	if finished.Done != 4 || finished.RetryTotal != 0 {
		t.Fatalf("finished = %+v", finished)
	}
	if got := maxInFlight.Load(); got != 2 {
		t.Fatalf("max concurrency = %d, want exactly 2", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(starts) != 4 {
		t.Fatalf("starts = %d", len(starts))
	}
	for i := 1; i < len(starts); i++ {
		if gap := starts[i].Sub(starts[i-1]); gap < 50*time.Millisecond {
			t.Fatalf("start gap %d = %s, want staggered >=50ms", i, gap)
		}
	}
}

// A first-round failure that passes the sequential retry is ok, and
// the retry clears the pending failure recorded against the ready
// cache by round one.
func TestVpnGateProbeRetryPasses(t *testing.T) {
	rows := []probeFixtureNode{{"vpn-jp-1", "203.0.113.11", "JP", 10}}
	seedProbePool(t, []string{"JP"}, true, rows)
	seedProbeCache(t, rows[0].id(), "JP", VpnGateTestOK, 100, time.Hour)
	useFakeVpnGateProbe(t, newFakeVpnGateProbe())

	oldFn := vpnGateProbeNodeFn
	vpnGateProbeNodeFn = func(ctx context.Context, node model.VpnGateNode, tag string) vpnGateProbeResult {
		if vpnGateProbeAttempt(ctx) == 1 {
			return vpnGateProbeResult{nodeID: vpnGateNodeID(node), country: "JP",
				category: VpnGateTestTimeout, errText: vpnGateFailureText(VpnGateTestTimeout, 1)}
		}
		return vpnGateProbeResult{nodeID: vpnGateNodeID(node), country: "JP",
			category: VpnGateTestOK, exitIP: "203.0.113.200", latency: 42}
	}
	t.Cleanup(func() { vpnGateProbeNodeFn = oldFn })

	if _, err := (&VpnGateService{}).StartVpnGateProbe(nil); err != nil {
		t.Fatal(err)
	}
	finished := waitProbeFinished(t)
	if finished.Total != 2 || finished.Done != 2 || finished.RetryTotal != 1 || finished.RetryDone != 1 {
		t.Fatalf("finished = %+v, want 1 probe + 1 retry", finished)
	}
	row := loadVpnGateProbeCache(database.GetDB())[rows[0].id()]
	if row.State != VpnGateHealthReady || row.Category != VpnGateTestOK ||
		row.PendingFailures != 0 || row.LatencyMs != 42 {
		t.Fatalf("cache after retry pass = %+v", row)
	}
}

// A node failing both rounds degrades a ready cache to failed, with
// the retry timeout text.
func TestVpnGateProbeRetryStillFailsDegrades(t *testing.T) {
	rows := []probeFixtureNode{{"vpn-jp-1", "203.0.113.11", "JP", 10}}
	seedProbePool(t, []string{"JP"}, true, rows)
	seedProbeCache(t, rows[0].id(), "JP", VpnGateTestOK, 100, time.Hour)
	probe := newFakeVpnGateProbe()
	probe.waitHook = func(ctx context.Context, tag string) (core.EndpointStatus, error) {
		return core.EndpointStatus{Found: true, IsOpenVPN: true, State: "connecting"},
			core.ErrEndpointWaitTimeout
	}
	useFakeVpnGateProbe(t, probe)

	if _, err := (&VpnGateService{}).StartVpnGateProbe(nil); err != nil {
		t.Fatal(err)
	}
	waitProbeFinished(t)
	row := loadVpnGateProbeCache(database.GetDB())[rows[0].id()]
	if row.State != VpnGateHealthFailed || row.Category != VpnGateTestTimeout ||
		row.Error != "握手超时，复测仍超时" || row.PendingFailures != 0 {
		t.Fatalf("cache after two failures = %+v", row)
	}
	probe.mu.Lock()
	added := len(probe.added)
	probe.mu.Unlock()
	if added != 2 {
		t.Fatalf("temporary endpoints = %d, want first + retry", added)
	}
}

// Debounce: one failure against a ready cache keeps it ready with a
// pending count, a monitor repeat inside a minute does not recount,
// a second distinct failure degrades, and an ok clears pending.
func TestVpnGateProbeCacheDebounce(t *testing.T) {
	initVpnGateTestDB(t)
	resetVpnGateProbeState(t)
	ok := vpnGateProbeResult{nodeID: "vpn-jp-1|203.0.113.11", country: "JP",
		category: VpnGateTestOK, exitIP: "203.0.113.200", latency: 100}
	fail := vpnGateProbeResult{nodeID: ok.nodeID, country: "JP",
		category: VpnGateTestTimeout, errText: "握手超时，待复测", countFailure: true}
	storeVpnGateProbeState(ok)
	storeVpnGateProbeState(fail)
	row := loadVpnGateProbeCache(database.GetDB())[ok.nodeID]
	if row.State != VpnGateHealthReady || row.Category != VpnGateTestOK ||
		row.PendingFailures != 1 || row.PendingCategory != VpnGateTestTimeout ||
		row.PendingFailureAt == 0 || row.ExitIP != "203.0.113.200" {
		t.Fatalf("after one failure = %+v, want ready+pending1", row)
	}
	health := vpnGateProbeHealth(row, &VpnGateConfig{ProbeIntervalMinutes: 15}, time.Now())
	if health.State != VpnGateHealthReady || health.PendingFailures != 1 ||
		health.Error != "单次探测失败，待复测确认" {
		t.Fatalf("pending health = %+v", health)
	}
	// Monitor repeat (not a distinct observation) does not recount.
	repeat := fail
	repeat.countFailure = false
	storeVpnGateProbeState(repeat)
	if row = loadVpnGateProbeCache(database.GetDB())[ok.nodeID]; row.PendingFailures != 1 {
		t.Fatalf("after monitor repeat pending = %d, want 1", row.PendingFailures)
	}
	// Ok clears pending.
	storeVpnGateProbeState(ok)
	if row = loadVpnGateProbeCache(database.GetDB())[ok.nodeID]; row.PendingFailures != 0 ||
		row.State != VpnGateHealthReady {
		t.Fatalf("after ok = %+v", row)
	}
	// Two distinct failures degrade.
	storeVpnGateProbeState(fail)
	storeVpnGateProbeState(fail)
	if row = loadVpnGateProbeCache(database.GetDB())[ok.nodeID]; row.State != VpnGateHealthFailed ||
		row.Category != VpnGateTestTimeout || row.PendingFailures != 0 {
		t.Fatalf("after two failures = %+v, want failed", row)
	}
}

// A materialised node whose ready health is minutes old (inside the
// 10-minute window) is reused, not re-dialled; a fresh failed
// reading is reused too and not retried in the same run.
func TestVpnGateBatchProbeReusesMaterialisedReadyAndFailed(t *testing.T) {
	rows := []probeFixtureNode{
		{"vpn-jp-selected", "203.0.113.11", "JP", 10},
		{"vpn-jp-other", "203.0.113.12", "JP", 20},
	}
	seedProbePool(t, []string{"JP"}, true, rows)
	svc := &VpnGateService{}
	cfg, _ := svc.GetVpnGateConfig()
	cfg.Limit = 1
	var nodes []model.VpnGateNode
	database.GetDB().Find(&nodes)
	applyVpnGateSelection(nodes, cfg)
	if _, err := svc.storeVpnGatePool(nodes, cfg, &vpnGateSelection{}, false); err != nil {
		t.Fatal(err)
	}
	probe := newFakeVpnGateProbe()
	probe.waitHook = func(ctx context.Context, tag string) (core.EndpointStatus, error) {
		return readyStatus(), nil
	}
	probe.exitHook = func(ctx context.Context, tag string) core.ExitIPResult {
		return core.ExitIPResult{OK: true, IP: "203.0.113.201", Delay: 50}
	}
	useFakeVpnGateProbe(t, probe)

	// Ready 5 minutes ago: reused.
	recordVpnGateProbe("vpngate-jp-1", core.ExitIPResult{OK: true, IP: "203.0.113.200", Delay: 77})
	entry := vpnGateHealthEntryFor("vpngate-jp-1")
	vpnGateHealthMu.Lock()
	entry.health.LastCheck = time.Now().Add(-5 * time.Minute).UTC().Format(time.RFC3339)
	vpnGateHealthMu.Unlock()
	if _, err := svc.StartVpnGateProbe(nil); err != nil {
		t.Fatal(err)
	}
	waitProbeFinished(t)
	probe.mu.Lock()
	added := append([]string{}, probe.added...)
	probe.mu.Unlock()
	if len(added) != 1 || added[0] != vpnGateProbeEndpointTag(rows[1].id()) {
		t.Fatalf("temporary endpoints = %v, want only the unmaterialised node", added)
	}

	// Fresh failed reading: reused, no retry round for it.
	resetVpnGateProbeState(t)
	recordVpnGateFailure("vpngate-jp-1", "authentication failed")
	if _, err := svc.StartVpnGateProbe(nil); err != nil {
		t.Fatal(err)
	}
	finished := waitProbeFinished(t)
	if finished.Total != 2 || finished.RetryTotal != 0 {
		t.Fatalf("finished = %+v, want no retry for reused failed", finished)
	}
}

// TCP pre-check through warp-free: a definite refusal is unreachable
// without a temporary endpoint; an ambiguous timeout falls through
// to the full tunnel; UDP is never pre-checked.
func TestVpnGateProbePrecheck(t *testing.T) {
	rows := []probeFixtureNode{{"vpn-jp-1", "203.0.113.11", "JP", 10}}
	nodes := seedProbePool(t, []string{"JP"}, true, rows)
	probe := newFakeVpnGateProbe()
	probe.waitHook = func(ctx context.Context, tag string) (core.EndpointStatus, error) {
		return readyStatus(), nil
	}
	probe.exitHook = func(ctx context.Context, tag string) core.ExitIPResult {
		return core.ExitIPResult{OK: true, IP: "203.0.113.200", Delay: 30}
	}
	useFakeVpnGateProbe(t, probe)
	node := nodes[0]
	ctx := context.WithValue(context.Background(), vpnGateProbeAttemptKey{}, 1)

	probe.dialHook = func(ctx context.Context, tag, network, host string, port int) (net.Conn, error) {
		if tag != FreeNodeTag || network != "tcp" || host != "203.0.113.11" || port != 1590 {
			t.Errorf("precheck dial = %s %s %s:%d, want warp-free tcp remote", tag, network, host, port)
		}
		return nil, fmt.Errorf("dial tcp 203.0.113.11:1590: connect: connection refused")
	}
	result := probeVpnGatePoolNode(ctx, node, "")
	if result.category != VpnGateTestUnreachable || result.errText != "无响应" {
		t.Fatalf("refused precheck = %+v, want unreachable/无响应", result)
	}
	probe.mu.Lock()
	added := len(probe.added)
	probe.mu.Unlock()
	if added != 0 {
		t.Fatalf("temporary endpoints after refused precheck = %d, want 0", added)
	}

	probe.dialHook = func(ctx context.Context, tag, network, host string, port int) (net.Conn, error) {
		return nil, fmt.Errorf("dial tcp 203.0.113.11:1590: i/o timeout")
	}
	result = probeVpnGatePoolNode(ctx, node, "")
	if result.category != VpnGateTestOK {
		t.Fatalf("ambiguous precheck = %+v, want fall through to tunnel ok", result)
	}

	udpNode := node
	udpNode.OpenVPNConfig = strings.Replace(node.OpenVPNConfig, "proto tcp", "proto udp", 1)
	probe.dialHook = func(ctx context.Context, tag, network, host string, port int) (net.Conn, error) {
		t.Error("UDP node must not be pre-checked")
		return nil, fmt.Errorf("connection refused")
	}
	result = probeVpnGatePoolNode(ctx, udpNode, "")
	if result.category != VpnGateTestOK {
		t.Fatalf("udp probe = %+v, want ok without precheck", result)
	}
}

// Cancelling during the retry round writes no retry failure over
// the first round's recorded state.
func TestVpnGateProbeCancelDuringRetryWritesNothing(t *testing.T) {
	rows := []probeFixtureNode{{"vpn-jp-1", "203.0.113.11", "JP", 10}}
	seedProbePool(t, []string{"JP"}, true, rows)
	useFakeVpnGateProbe(t, newFakeVpnGateProbe())
	retryStarted := make(chan struct{}, 1)
	oldFn := vpnGateProbeNodeFn
	vpnGateProbeNodeFn = func(ctx context.Context, node model.VpnGateNode, tag string) vpnGateProbeResult {
		if vpnGateProbeAttempt(ctx) == 2 {
			retryStarted <- struct{}{}
			<-ctx.Done()
			return vpnGateProbeResult{nodeID: vpnGateNodeID(node), country: "JP",
				category: VpnGateTestError, errText: "探测冲突/核心异常"}
		}
		return vpnGateProbeResult{nodeID: vpnGateNodeID(node), country: "JP",
			category: VpnGateTestTimeout, errText: "握手超时，待复测"}
	}
	t.Cleanup(func() { vpnGateProbeNodeFn = oldFn })

	svc := &VpnGateService{}
	if _, err := svc.StartVpnGateProbe(nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-retryStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("retry round did not start")
	}
	if _, err := svc.CancelVpnGateProbe(); err != nil {
		t.Fatal(err)
	}
	finished := waitProbeFinished(t)
	if !finished.Cancelled {
		t.Fatalf("finished = %+v, want cancelled", finished)
	}
	row := loadVpnGateProbeCache(database.GetDB())[rows[0].id()]
	if row.Category != VpnGateTestTimeout || row.Error != "握手超时，待复测" {
		t.Fatalf("cache after cancel in retry = %+v, want first-round state only", row)
	}
}

// Operator-facing failure text is short Chinese per category.
func TestVpnGateFailureText(t *testing.T) {
	cases := []struct {
		category string
		attempt  int
		want     string
	}{
		{VpnGateTestOK, 1, ""},
		{VpnGateTestTimeout, 1, "握手超时，待复测"},
		{VpnGateTestTimeout, 2, "握手超时，复测仍超时"},
		{VpnGateTestTimeout, 0, "握手超时"},
		{VpnGateTestAuthFailed, 1, "认证被拒"},
		{VpnGateTestUnreachable, 1, "无响应"},
		{VpnGateTestError, 1, "探测冲突/核心异常"},
	}
	for _, c := range cases {
		if got := vpnGateFailureText(c.category, c.attempt); got != c.want {
			t.Errorf("text(%s,%d) = %q, want %q", c.category, c.attempt, got, c.want)
		}
	}
}

// One batch attempt on a materialised node counts once towards the
// debounce (the scheduler's store), not twice via the health
// recorder as well: ready survives the first timeout, degrades on
// the retry's.
func TestVpnGateBatchMaterialisedTimeoutCountsOncePerAttempt(t *testing.T) {
	rows := []probeFixtureNode{{"vpn-jp-selected", "203.0.113.11", "JP", 10}}
	seedProbePool(t, []string{"JP"}, true, rows)
	svc := &VpnGateService{}
	cfg, _ := svc.GetVpnGateConfig()
	cfg.Limit = 1
	var nodes []model.VpnGateNode
	database.GetDB().Find(&nodes)
	applyVpnGateSelection(nodes, cfg)
	if _, err := svc.storeVpnGatePool(nodes, cfg, &vpnGateSelection{}, false); err != nil {
		t.Fatal(err)
	}
	seedProbeCache(t, rows[0].id(), "JP", VpnGateTestOK, 100, time.Hour)
	probe := newFakeVpnGateProbe()
	probe.waitHook = func(ctx context.Context, tag string) (core.EndpointStatus, error) {
		return core.EndpointStatus{Found: true, IsOpenVPN: true, State: "connecting"},
			core.ErrEndpointWaitTimeout
	}
	useFakeVpnGateProbe(t, probe)
	// Stale failed live health: not reused, probed through own tag.
	entry := vpnGateHealthEntryFor("vpngate-jp-1")
	vpnGateHealthMu.Lock()
	entry.health = VpnGateHealth{State: VpnGateHealthFailed, Category: VpnGateTestTimeout,
		LastCheck: time.Now().Add(-5 * time.Minute).UTC().Format(time.RFC3339)}
	vpnGateHealthMu.Unlock()

	for attempt, wantPending := range []int{1, 0} {
		ctx := context.WithValue(context.Background(), vpnGateProbeAttemptKey{}, attempt+1)
		result := probeVpnGatePoolNode(ctx, nodes[0], "vpngate-jp-1")
		result.countFailure = true
		storeVpnGateProbeState(result)
		row := loadVpnGateProbeCache(database.GetDB())[rows[0].id()]
		if row.PendingFailures != wantPending {
			t.Fatalf("attempt %d pending = %d, want %d (row %+v)", attempt+1, row.PendingFailures, wantPending, row)
		}
		if attempt == 0 && row.State != VpnGateHealthReady {
			t.Fatalf("after first attempt state = %s, want ready", row.State)
		}
		if attempt == 1 && row.State != VpnGateHealthFailed {
			t.Fatalf("after retry state = %s, want failed", row.State)
		}
	}
	// Batch timeouts do not move the failover death counter.
	vpnGateHealthMu.Lock()
	consec := entry.consecFailures
	vpnGateHealthMu.Unlock()
	if consec != 0 {
		t.Fatalf("consecFailures = %d, want 0 from batch probe alone", consec)
	}
}
