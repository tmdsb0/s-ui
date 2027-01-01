package service

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alireza0/s-ui/core"
	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
)

// fakeVpnGateProbe is a scripted tunnel: per-tag status, wait outcome
// and exit-IP result, recording rebuild calls.
type fakeVpnGateProbe struct {
	mu          sync.Mutex
	status      map[string]core.EndpointStatus
	waitErr     map[string]error
	exit        map[string]core.ExitIPResult
	removed     []string
	added       []string
	replaced    []string
	afterRemove func(tag string)
	// Hooks for the batch-probe tests, where temporary endpoint tags
	// are derived per node and outcomes are scripted by tag.
	waitHook func(ctx context.Context, tag string) (core.EndpointStatus, error)
	exitHook func(ctx context.Context, tag string) core.ExitIPResult
	addHook  func(tag string, config []byte)
	dialHook func(ctx context.Context, tag, network, host string, port int) (net.Conn, error)
	dialed   []string
}

func newFakeVpnGateProbe() *fakeVpnGateProbe {
	return &fakeVpnGateProbe{
		status:  map[string]core.EndpointStatus{},
		waitErr: map[string]error{},
		exit:    map[string]core.ExitIPResult{},
	}
}

func (f *fakeVpnGateProbe) IsRunning() bool { return true }

func (f *fakeVpnGateProbe) OpenVPNEndpointStatus(tag string) core.EndpointStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status[tag]
}

func (f *fakeVpnGateProbe) WaitEndpointReady(ctx context.Context, tag string, timeout time.Duration) (core.EndpointStatus, error) {
	if f.waitHook != nil {
		return f.waitHook(ctx, tag)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status[tag], f.waitErr[tag]
}

func (f *fakeVpnGateProbe) CheckExitIPContext(ctx context.Context, tag string, timeout time.Duration) core.ExitIPResult {
	if f.exitHook != nil {
		return f.exitHook(ctx, tag)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.exit[tag]
}

// DialThroughTag scripts the TCP pre-check: by default the remote
// answers (a pipe conn the caller closes at once).
func (f *fakeVpnGateProbe) DialThroughTag(ctx context.Context, tag, network, host string, port int, timeout time.Duration) (net.Conn, error) {
	f.mu.Lock()
	f.dialed = append(f.dialed, tag+" "+network+" "+host)
	hook := f.dialHook
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, tag, network, host, port)
	}
	client, server := net.Pipe()
	_ = server.Close()
	return client, nil
}

func (f *fakeVpnGateProbe) RemoveEndpoint(tag string) error {
	f.mu.Lock()
	f.removed = append(f.removed, tag)
	after := f.afterRemove
	f.mu.Unlock()
	if after != nil {
		after(tag)
	}
	return nil
}

func (f *fakeVpnGateProbe) AddEndpoint(config []byte) error {
	var parsed struct {
		Tag string `json:"tag"`
	}
	_ = json.Unmarshal(config, &parsed)
	f.mu.Lock()
	f.added = append(f.added, parsed.Tag)
	// The rebuilt endpoint starts connecting.
	f.status[parsed.Tag] = core.EndpointStatus{Found: true, IsOpenVPN: true, State: "connecting"}
	hook := f.addHook
	f.mu.Unlock()
	if hook != nil {
		hook(parsed.Tag, config)
	}
	return nil
}

func (f *fakeVpnGateProbe) ReplaceOutbound(oldTag string, config []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.replaced = append(f.replaced, oldTag)
	return nil
}

func useFakeVpnGateProbe(t *testing.T, probe *fakeVpnGateProbe) {
	t.Helper()
	old := vpnGateProbeOverride
	vpnGateProbeOverride = probe
	vpnGateHealthMu.Lock()
	vpnGateHealthByTag = map[string]*vpnGateHealthEntry{}
	vpnGateHealthMu.Unlock()
	t.Cleanup(func() {
		vpnGateProbeOverride = old
		vpnGateHealthMu.Lock()
		vpnGateHealthByTag = map[string]*vpnGateHealthEntry{}
		vpnGateHealthMu.Unlock()
	})
}

func readyStatus() core.EndpointStatus {
	return core.EndpointStatus{Found: true, IsOpenVPN: true, State: "connected"}
}

func TestClassifyVpnGateFailure(t *testing.T) {
	cases := map[string]string{
		"authentication failed: terminal (auth-retry none)": VpnGateTestAuthFailed,
		"AUTH_FAILED": VpnGateTestAuthFailed,
		"x509: certificate signed by unknown authority": VpnGateTestAuthFailed,
		"TLS handshake timeout":                         VpnGateTestAuthFailed,
		"dial tcp 203.0.113.1:443: i/o timeout":         VpnGateTestUnreachable,
		"connection refused":                            VpnGateTestUnreachable,
		"lookup api64.ipify.org: no such host":          VpnGateTestUnreachable,
		"exit ip check: unexpected status 502":          VpnGateTestError,
	}
	for text, want := range cases {
		if got := classifyVpnGateFailure(text); got != want {
			t.Errorf("classify(%q) = %s, want %s", text, got, want)
		}
	}
}

func TestVpnGateRebuildBackoff(t *testing.T) {
	want := []time.Duration{
		15 * time.Second, 30 * time.Second, time.Minute,
		2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute,
	}
	for i, expected := range want {
		if got := vpnGateRebuildBackoff(i + 1); got != expected {
			t.Errorf("backoff(%d) = %v, want %v", i+1, got, expected)
		}
	}
}

// The node test waits for readiness and only then dials: ok carries the
// real exit IP, and the health registry records it.
func TestTestVpnGateNodeWaitsAndProbes(t *testing.T) {
	probe := newFakeVpnGateProbe()
	probe.status["vpngate-jp-1"] = readyStatus()
	probe.exit["vpngate-jp-1"] = core.ExitIPResult{OK: true, IP: "203.0.113.9", Delay: 123}
	useFakeVpnGateProbe(t, probe)

	result := testVpnGateNode(context.Background(), VpnGateSelectedNode{
		ID: "vpn-jp|203.0.113.9", Tag: "vpngate-jp-1",
	})
	if !result.OK || result.Category != VpnGateTestOK || result.ExitIP != "203.0.113.9" ||
		result.LatencyMs != 123 || result.Error != "" {
		t.Fatalf("result = %+v", result)
	}
	health := vpnGateHealthSnapshot("vpngate-jp-1")
	if health.State != VpnGateHealthReady || health.ExitIP != "203.0.113.9" ||
		health.LatencyMs != 123 || health.LastCheck == "" {
		t.Fatalf("health = %+v", health)
	}
}

func TestTestVpnGateNodeCategories(t *testing.T) {
	node := VpnGateSelectedNode{ID: "vpn-jp|203.0.113.9", Tag: "vpngate-jp-1"}

	// Still connecting at the deadline: timeout, never "not ready yet".
	probe := newFakeVpnGateProbe()
	probe.status[node.Tag] = core.EndpointStatus{Found: true, IsOpenVPN: true, State: "connecting"}
	probe.waitErr[node.Tag] = core.ErrEndpointWaitTimeout
	useFakeVpnGateProbe(t, probe)
	result := testVpnGateNode(context.Background(), node)
	if result.OK || result.Category != VpnGateTestTimeout ||
		strings.Contains(result.Error, "endpoint is not ready yet") {
		t.Fatalf("timeout result = %+v", result)
	}
	if health := vpnGateHealthSnapshot(node.Tag); health.State != VpnGateHealthConnecting {
		t.Fatalf("health after timeout = %+v", health)
	}

	// Terminal auth failure: auth_failed with the kernel's reason.
	probe = newFakeVpnGateProbe()
	probe.status[node.Tag] = core.EndpointStatus{Found: true, IsOpenVPN: true, State: "error",
		Error: "authentication failed: terminal (auth-retry none)"}
	probe.waitErr[node.Tag] = &core.EndpointTerminalError{Reason: probe.status[node.Tag].Error}
	useFakeVpnGateProbe(t, probe)
	result = testVpnGateNode(context.Background(), node)
	if result.OK || result.Category != VpnGateTestAuthFailed || result.Error == "" {
		t.Fatalf("auth result = %+v", result)
	}
	if health := vpnGateHealthSnapshot(node.Tag); health.State != VpnGateHealthFailed {
		t.Fatalf("health after auth failure = %+v", health)
	}

	// Tunnel up, egress dial dead: unreachable.
	probe = newFakeVpnGateProbe()
	probe.status[node.Tag] = readyStatus()
	probe.exit[node.Tag] = core.ExitIPResult{Error: "dial tcp: i/o timeout"}
	useFakeVpnGateProbe(t, probe)
	result = testVpnGateNode(context.Background(), node)
	if result.OK || result.Category != VpnGateTestUnreachable {
		t.Fatalf("unreachable result = %+v", result)
	}

	// Not materialised: error, no dial.
	result = testVpnGateNode(context.Background(), VpnGateSelectedNode{ID: node.ID})
	if result.Category != VpnGateTestError {
		t.Fatalf("unmaterialised result = %+v", result)
	}
}

// The health state machine: connecting is noted, connected is probed to
// ready, terminal failure is rebuilt (endpoint removed/re-added, group
// re-created so it re-resolves the member), and backoff stops a second
// rebuild inside the window.
func TestVpnGateHealthStateMachineAndRebuild(t *testing.T) {
	initVpnGateTestDB(t)
	db := database.GetDB()
	endpoint := model.Endpoint{
		Type: "openvpn-client", Tag: "vpngate-jp-1",
		Options: json.RawMessage(`{"server":"203.0.113.9"}`),
		Ext:     json.RawMessage(`{"managed":"vpngate"}`),
	}
	if err := db.Create(&endpoint).Error; err != nil {
		t.Fatal(err)
	}
	group := model.Outbound{
		Type: "selector", Tag: VpnGateExitTag,
		Options: json.RawMessage(`{"outbounds":["vpngate-jp-1"],"default":"vpngate-jp-1"}`),
	}
	if err := db.Create(&group).Error; err != nil {
		t.Fatal(err)
	}

	probe := newFakeVpnGateProbe()
	useFakeVpnGateProbe(t, probe)
	ctx := context.Background()

	// Connecting.
	probe.status["vpngate-jp-1"] = core.EndpointStatus{Found: true, IsOpenVPN: true, State: "connecting"}
	vpnGateCheckTag(ctx, "vpngate-jp-1")
	if health := vpnGateHealthSnapshot("vpngate-jp-1"); health.State != VpnGateHealthConnecting {
		t.Fatalf("connecting health = %+v", health)
	}

	// Connected and egress answers: ready with the exit IP.
	probe.status["vpngate-jp-1"] = readyStatus()
	probe.exit["vpngate-jp-1"] = core.ExitIPResult{OK: true, IP: "203.0.113.9", Delay: 80}
	vpnGateCheckTag(ctx, "vpngate-jp-1")
	if health := vpnGateHealthSnapshot("vpngate-jp-1"); health.State != VpnGateHealthReady ||
		health.ExitIP != "203.0.113.9" || health.LatencyMs != 80 {
		t.Fatalf("ready health = %+v", health)
	}

	// Terminal failure: first check arms the backoff, and once due the
	// endpoint is rebuilt and the group re-created.
	probe.status["vpngate-jp-1"] = core.EndpointStatus{Found: true, IsOpenVPN: true,
		State: "error", Error: "authentication failed"}
	vpnGateCheckTag(ctx, "vpngate-jp-1")
	if health := vpnGateHealthSnapshot("vpngate-jp-1"); health.State != VpnGateHealthFailed ||
		health.Error != "认证被拒" {
		t.Fatalf("failed health = %+v", health)
	}
	if len(probe.removed) != 0 {
		t.Fatalf("rebuilt before backoff due: %v", probe.removed)
	}
	entry := vpnGateHealthEntryFor("vpngate-jp-1")
	vpnGateHealthMu.Lock()
	entry.nextRebuild = time.Now().Add(-time.Second)
	vpnGateHealthMu.Unlock()
	vpnGateCheckTag(ctx, "vpngate-jp-1")
	if len(probe.removed) != 1 || len(probe.added) != 1 ||
		len(probe.replaced) != 1 || probe.replaced[0] != VpnGateExitTag {
		t.Fatalf("rebuild calls removed=%v added=%v replaced=%v",
			probe.removed, probe.added, probe.replaced)
	}
	if health := vpnGateHealthSnapshot("vpngate-jp-1"); health.State != VpnGateHealthConnecting {
		t.Fatalf("health after rebuild = %+v", health)
	}

	// The rebuilt endpoint dies terminally again at once: backoff must
	// hold the next rebuild, not loop.
	probe.status["vpngate-jp-1"] = core.EndpointStatus{Found: true, IsOpenVPN: true,
		State: "error", Error: "authentication failed"}
	vpnGateCheckTag(ctx, "vpngate-jp-1")
	if len(probe.removed) != 1 {
		t.Fatalf("second rebuild inside backoff: %v", probe.removed)
	}
}

// getVpnGatePool nodes carry health; getClientExits carries per-client
// health including the offline pin.
func TestVpnGateHealthInPoolAndClientExits(t *testing.T) {
	initVpnGateTestDB(t)
	db := database.GetDB()
	if err := db.Create(&model.Endpoint{
		Type: "warp-free", Tag: FreeNodeTag, Options: json.RawMessage(`{}`),
	}).Error; err != nil {
		t.Fatal(err)
	}
	pool := &VpnGateService{}
	if _, err := pool.SetVpnGateConfig(VpnGateConfig{
		Enabled: true, Countries: []string{"JP"}, Limit: 1, RefreshHours: 6,
	}); err != nil {
		t.Fatal(err)
	}
	body := vpnGateFixtureCSV(t, vpnGateFixtureRows(t))
	vpnGateFetch = func(ctx context.Context) ([]byte, error) { return body, nil }
	status, err := pool.RefreshVpnGate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(status.Selected) != 1 {
		t.Fatalf("selected = %+v", status.Selected)
	}
	selected := status.Selected[0]

	probe := newFakeVpnGateProbe()
	probe.status[selected.Tag] = readyStatus()
	probe.exit[selected.Tag] = core.ExitIPResult{OK: true, IP: selected.IP, Delay: 42}
	useFakeVpnGateProbe(t, probe)
	vpnGateCheckTag(context.Background(), selected.Tag)

	status, err = pool.GetVpnGatePool()
	if err != nil {
		t.Fatal(err)
	}
	var found *VpnGateSelectedNode
	for i := range status.Nodes {
		if status.Nodes[i].ID == selected.ID {
			found = &status.Nodes[i]
		}
		// Every node row carries a health object with a state.
		if status.Nodes[i].Health.State == "" {
			t.Fatalf("node %s has no health state", status.Nodes[i].ID)
		}
	}
	if found == nil || found.Health.State != VpnGateHealthReady ||
		found.Health.ExitIP != selected.IP || found.Health.LatencyMs != 42 ||
		found.Health.LastCheck == "" {
		t.Fatalf("selected node health = %+v", found)
	}
	raw, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"health":{"state":"ready"`) {
		t.Fatalf("pool JSON lacks health object: %s", raw)
	}

	addClientRow(t, "alice")
	addClientRow(t, "bob")
	clients := &ClientExitService{}
	if _, err := clients.SetClientExit("alice", ExitVPNGate); err != nil {
		t.Fatal(err)
	}
	if _, err := clients.SetClientExit("bob", ClientExitNodePrefix+"gone.example|198.51.100.7"); err == nil {
		// Pinning a node outside the pool is refused at set time; the
		// offline state is for a pin whose node later leaves. Store it
		// directly to exercise the read path.
		t.Fatal("pinning an absent node was accepted")
	}
	if err := db.Create(&model.ClientExit{
		ClientName: "bob", Exit: ClientExitNodePrefix + "gone.example|198.51.100.7",
	}).Error; err != nil {
		t.Fatal(err)
	}
	exits, err := clients.GetClientExits()
	if err != nil {
		t.Fatal(err)
	}
	if health := exits.Health["alice"]; health.State != VpnGateHealthReady || health.ExitIP != selected.IP {
		t.Fatalf("alice health = %+v", health)
	}
	if health := exits.Health["bob"]; health.State != VpnGateHealthFailed || health.Error == "" ||
		!exits.Offline["bob"] {
		t.Fatalf("bob health = %+v offline=%v", health, exits.Offline["bob"])
	}
}
