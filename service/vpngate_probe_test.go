package service

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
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
// temporary endpoint, at most four at a time, classifies the outcomes,
// persists them, and leaves no temporary endpoint or DB row behind.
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
	if finished.Done != 6 || finished.Cancelled || finished.FinishedAt == "" {
		t.Fatalf("finished = %+v", finished)
	}
	if got := maxInFlight.Load(); got > vpnGateProbeConcurrency || got < 2 {
		t.Fatalf("max concurrency = %d, want 2..%d", got, vpnGateProbeConcurrency)
	}

	// Temporary endpoints: six added, six removed, none in the DB.
	probe.mu.Lock()
	added, removed := append([]string{}, probe.added...), append([]string{}, probe.removed...)
	probe.mu.Unlock()
	if len(added) != 6 || len(removed) != 6 {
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
	if row := cache[rows[4].id()]; row.Category != VpnGateTestTimeout || row.State != VpnGateHealthFailed {
		t.Fatalf("timeout cache row = %+v", row)
	}
	if row := cache[rows[5].id()]; row.Category != VpnGateTestAuthFailed {
		t.Fatalf("auth cache row = %+v", row)
	}
	pool, err := svc.GetVpnGatePool()
	if err != nil {
		t.Fatal(err)
	}
	if pool.Probe.Done != 6 || pool.Probe.Running {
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
	for inFlight.Load() < vpnGateProbeConcurrency && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := inFlight.Load(); got != vpnGateProbeConcurrency {
		t.Fatalf("in flight = %d, want %d", got, vpnGateProbeConcurrency)
	}
	if _, err := svc.CancelVpnGateProbe(); err != nil {
		t.Fatal(err)
	}
	finished := waitProbeFinished(t)
	if !finished.Cancelled || finished.Done != vpnGateProbeConcurrency {
		t.Fatalf("cancelled status = %+v", finished)
	}
	if got := maxInFlight.Load(); got != vpnGateProbeConcurrency {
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
