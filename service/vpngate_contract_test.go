package service

// Frontend/backend contract alignment: startVpnGateProbe's countries
// override and testVpnGateNodes' single-node selector.

import (
	"context"
	"testing"

	"github.com/alireza0/s-ui/core"
)

// The form's countries override the probe scope for one run without
// touching the stored selection; an invalid override is refused.
func TestVpnGateProbeCountriesOverride(t *testing.T) {
	rows := []probeFixtureNode{
		{"vpn-jp-1", "203.0.113.11", "JP", 10},
		{"vpn-jp-2", "203.0.113.12", "JP", 20},
		{"vpn-kr-1", "203.0.113.21", "KR", 5},
	}
	seedProbePool(t, []string{"JP"}, true, rows)
	probe := newFakeVpnGateProbe()
	probe.waitHook = func(ctx context.Context, tag string) (core.EndpointStatus, error) {
		return readyStatus(), nil
	}
	probe.exitHook = func(ctx context.Context, tag string) core.ExitIPResult {
		return core.ExitIPResult{OK: true, IP: "203.0.113.200", Delay: 42}
	}
	useFakeVpnGateProbe(t, probe)

	svc := &VpnGateService{}
	if _, err := svc.StartVpnGateProbe([]string{"KOR"}); err == nil {
		t.Fatal("invalid countries override accepted")
	}
	// Saved selection is JP (2 nodes); overriding to KR probes 1.
	status, err := svc.StartVpnGateProbe([]string{"kr"})
	if err != nil {
		t.Fatal(err)
	}
	if status.Total != 1 {
		t.Fatalf("override probe total = %d, want 1 (KR only)", status.Total)
	}
	waitProbeFinished(t)
	cfg, err := svc.GetVpnGateConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Countries) != 1 || cfg.Countries[0] != "JP" {
		t.Fatalf("stored countries = %v, want [JP] untouched by override", cfg.Countries)
	}
}

// A selector names exactly one pool node -- including one outside the
// selected set, dialled through a temporary endpoint -- and the
// result carries that node's id/tag. An unknown selector is an error,
// not a test of everything.
func TestVpnGateSingleNodeTestSelector(t *testing.T) {
	rows := []probeFixtureNode{
		{"vpn-jp-1", "203.0.113.11", "JP", 10},
		{"vpn-kr-1", "203.0.113.21", "KR", 5},
	}
	nodes := seedProbePool(t, []string{"JP"}, true, rows)
	probe := newFakeVpnGateProbe()
	probe.waitHook = func(ctx context.Context, tag string) (core.EndpointStatus, error) {
		return readyStatus(), nil
	}
	probe.exitHook = func(ctx context.Context, tag string) core.ExitIPResult {
		return core.ExitIPResult{OK: true, IP: "203.0.113.201", Delay: 77}
	}
	useFakeVpnGateProbe(t, probe)

	svc := &VpnGateService{}
	kr := nodes[1]
	results, err := svc.TestVpnGateNodes(context.Background(), VpnGateNodeSelector{
		NodeID:   vpnGateNodeID(kr),
		Tag:      kr.Tag,
		Hostname: kr.Hostname,
		IP:       kr.IP,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || !results[0].OK || results[0].ExitIP != "203.0.113.201" ||
		results[0].ID != vpnGateNodeID(kr) || results[0].Tag != kr.Tag {
		t.Fatalf("single-node results = %+v", results)
	}
	// Mismatched identity (stale row) and unknown node: refused.
	if _, err := svc.TestVpnGateNodes(context.Background(), VpnGateNodeSelector{
		Hostname: kr.Hostname, IP: "203.0.113.99",
	}); err == nil {
		t.Fatal("stale hostname/ip selector accepted")
	}
	if _, err := svc.TestVpnGateNodes(context.Background(), VpnGateNodeSelector{
		NodeID: "nope|203.0.113.1",
	}); err == nil {
		t.Fatal("unknown node selector accepted")
	}
}
