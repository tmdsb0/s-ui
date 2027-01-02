package service

import (
	"context"
	"testing"
	"time"

	"github.com/alireza0/s-ui/core"
	"github.com/alireza0/s-ui/database"
)

// Fast assigned-exit judgement and standby prewarm: an exit IP
// change counts towards death like a failed probe, a standby is
// warmed per pinned country and preferred over cache candidates,
// and a ready standby shortens the connecting judgement.

func resetStandbys(t *testing.T) {
	t.Helper()
	vpnGateStandbyMu.Lock()
	vpnGateStandbys = map[string]*vpnGateStandby{}
	vpnGateStandbyMu.Unlock()
	t.Cleanup(func() {
		vpnGateStandbyMu.Lock()
		vpnGateStandbys = map[string]*vpnGateStandby{}
		vpnGateStandbyMu.Unlock()
	})
}

func TestVpnGateExitIPChangeCountsTowardsDeath(t *testing.T) {
	tag := pinClientToDead(t, true)
	probe := newFakeVpnGateProbe()
	useFakeVpnGateProbe(t, probe)
	resetStandbys(t)

	recordVpnGateProbe(tag, core.ExitIPResult{OK: true, IP: "203.0.113.11"})
	if vpnGateTagDead(tag) {
		t.Fatal("dead after a passing probe")
	}
	// Same tunnel, different exit IP: one failure observation,
	// recorded IP unchanged, not yet dead.
	recordVpnGateProbe(tag, core.ExitIPResult{OK: true, IP: "198.51.100.9"})
	if vpnGateTagDead(tag) {
		t.Fatal("dead after one exit IP change")
	}
	if health := vpnGateHealthSnapshot(tag); health.ExitIP != "203.0.113.11" ||
		health.Error != "出口 IP 已变化" {
		t.Fatalf("health after IP change = %+v", health)
	}
	recordVpnGateProbe(tag, core.ExitIPResult{OK: true, IP: "198.51.100.9"})
	if !vpnGateTagDead(tag) {
		t.Fatal("not dead after two exit IP changes")
	}
}

func TestVpnGateStandbyWarmAndPreferred(t *testing.T) {
	tag := pinClientToDead(t, true)
	// Cache: candidate 100ms, other JP 50ms. Without a standby the
	// picker takes other; the warmed standby must win anyway.
	seedProbeCache(t, failoverCandidate.id(), "JP", VpnGateTestOK, 100, time.Minute)
	seedProbeCache(t, failoverOtherJP.id(), "JP", VpnGateTestOK, 50, time.Minute)
	probe := newFakeVpnGateProbe()
	useFakeVpnGateProbe(t, probe)
	resetStandbys(t)

	vpnGateStandbyPass(context.Background())
	vpnGateStandbyMu.Lock()
	standby := vpnGateStandbys["JP"]
	vpnGateStandbyMu.Unlock()
	if standby == nil {
		t.Fatal("no standby warmed for pinned country JP")
	}
	if standby.nodeID == failoverDead.id() {
		t.Fatal("standby is the pinned node itself")
	}
	if len(probe.added) != 1 || probe.added[0] != standby.tag {
		t.Fatalf("standby endpoint not added: %v", probe.added)
	}
	// Tunnel comes up; next pass probes the real exit IP.
	probe.mu.Lock()
	probe.status[standby.tag] = readyStatus()
	probe.exit[standby.tag] = core.ExitIPResult{OK: true, IP: "203.0.113.13", Delay: 40}
	probe.mu.Unlock()
	vpnGateStandbyPass(context.Background())
	if !vpnGateStandbyReady("JP") {
		t.Fatal("standby not ready after passing exit probe")
	}
	// Connecting judgement shortens while the standby is ready.
	if got := vpnGateConnectingTimeoutFor(tag); got != vpnGateConnectingTimeoutStandby {
		t.Fatalf("connecting timeout with standby = %v, want %v",
			got, vpnGateConnectingTimeoutStandby)
	}
	// Picker prefers the standby over a lower-latency cache node:
	// force the standby identity to the 100ms candidate.
	vpnGateStandbyMu.Lock()
	standby.nodeID = failoverCandidate.id()
	vpnGateStandbyMu.Unlock()
	cfg, _ := (&VpnGateService{}).GetVpnGateConfig()
	got, ok := pickVpnGateFailoverCandidate(database.GetDB(), "JP",
		failoverDead.id(), map[string]bool{}, cfg, time.Now())
	if !ok || vpnGateNodeID(got) != failoverCandidate.id() {
		t.Fatalf("candidate = %v/%v, want standby %s",
			vpnGateNodeID(got), ok, failoverCandidate.id())
	}
	// Consumed by a switch: registry clears for replenishment.
	// The connecting judgement stays short without a standby: the
	// standby accelerates replacement, it is not its precondition.
	vpnGateStandbyConsumed(failoverCandidate.id())
	if vpnGateStandbyReady("JP") {
		t.Fatal("standby still ready after consumption")
	}
	if got := vpnGateConnectingTimeoutFor(tag); got != vpnGateConnectingTimeoutStandby {
		t.Fatalf("connecting timeout without standby = %v, want %v",
			got, vpnGateConnectingTimeoutStandby)
	}
}

func TestVpnGateStandbyOnlyForPinnedCountries(t *testing.T) {
	seedProbePool(t, []string{"JP", "KR"}, true,
		[]probeFixtureNode{failoverDead, failoverCandidate, failoverKR})
	seedProbeCache(t, failoverCandidate.id(), "JP", VpnGateTestOK, 100, time.Minute)
	seedProbeCache(t, failoverKR.id(), "KR", VpnGateTestOK, 10, time.Minute)
	probe := newFakeVpnGateProbe()
	useFakeVpnGateProbe(t, probe)
	resetStandbys(t)

	// No pins at all: no standby, no endpoint, no resource use.
	vpnGateStandbyPass(context.Background())
	if len(probe.added) != 0 {
		t.Fatalf("standby warmed with no pins: %v", probe.added)
	}
}
