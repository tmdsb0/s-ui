package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/alireza0/s-ui/core"
	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
)

// Connecting-timeout failover: auth_retry nointeract retries silently
// forever, so a pinned node stuck in "connecting" never turns
// terminal. Past vpnGateConnectingTimeout (120s: one 60s auth-retry
// backoff plus a handshake) it is judged dead at once and the pin
// moves to a usable same-country node; before that it is grace, and
// the node switched to gets the same grace plus a minimum switch
// interval so switches cannot chain.

func setConnectingSince(tag string, since time.Time) {
	entry := vpnGateHealthEntryFor(tag)
	vpnGateHealthMu.Lock()
	entry.connectingSince = since
	vpnGateHealthMu.Unlock()
}

func connectingStatus() core.EndpointStatus {
	return core.EndpointStatus{Found: true, IsOpenVPN: true, State: "connecting"}
}

func TestVpnGateConnectingTimeoutSwitchesSameCountry(t *testing.T) {
	tag := pinClientToDead(t, true)
	seedProbeCache(t, failoverCandidate.id(), "JP", VpnGateTestOK, 100, time.Minute)
	seedProbeCache(t, failoverOtherJP.id(), "JP", VpnGateTestOK, 300, time.Minute)
	seedProbeCache(t, failoverKR.id(), "KR", VpnGateTestOK, 10, time.Minute)

	probe := newFakeVpnGateProbe()
	probe.status[tag] = connectingStatus()
	useFakeVpnGateProbe(t, probe)
	ctx := context.Background()

	// Grace: 29s connecting is not dead, and the API health carries
	// connecting_since / failover_deadline for the wait display.
	since := time.Now().Add(-29 * time.Second)
	setConnectingSince(tag, since)
	vpnGateCheckTag(ctx, tag)
	if got := clientMapping(t, "alice").Exit; got != ClientExitNodePrefix+failoverDead.id() {
		t.Fatalf("pin moved inside grace: %s", got)
	}
	exits, err := (&ClientExitService{}).GetClientExits()
	if err != nil {
		t.Fatal(err)
	}
	health := exits.Health["alice"]
	if health.State != VpnGateHealthConnecting ||
		health.ConnectingSince != since.Unix() ||
		health.FailoverDeadline != since.Add(vpnGateConnectingTimeoutStandby).Unix() {
		t.Fatalf("connecting health = %+v, want since=%d deadline=%d",
			health, since.Unix(), since.Add(vpnGateConnectingTimeoutStandby).Unix())
	}
	pool, err := (&VpnGateService{}).GetVpnGatePool()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(pool)
	if !strings.Contains(string(raw), `"connecting_since":`) ||
		!strings.Contains(string(raw), `"failover_deadline":`) {
		t.Fatalf("pool JSON lacks connecting fields: %s", raw)
	}

	// Past 30s: judged dead and switched to the lowest-latency
	// usable JP node (never the faster KR one), before any rebuild.
	setConnectingSince(tag, time.Now().Add(-121*time.Second))
	vpnGateCheckTag(ctx, tag)
	if got := clientMapping(t, "alice").Exit; got != ClientExitNodePrefix+failoverCandidate.id() {
		t.Fatalf("pin after connecting timeout = %s, want candidate %s",
			got, failoverCandidate.id())
	}
	if len(probe.removed) != 0 {
		t.Fatalf("old endpoint rebuilt before/without switch: %v", probe.removed)
	}
	exits, err = (&ClientExitService{}).GetClientExits()
	if err != nil {
		t.Fatal(err)
	}
	last := exits.LastSwitch["alice"]
	if last == nil || last.From != failoverDead.id() || last.To != failoverCandidate.id() ||
		!strings.Contains(last.Reason, "connecting timeout") {
		t.Fatalf("last_switch = %+v", last)
	}

	// The new node gets its own grace: connecting now, deadline
	// ~30s out, and an immediate re-check does not chain-switch.
	newTag := vpnGateUserEndpointTag(failoverCandidate.id())
	probe.status[newTag] = connectingStatus()
	vpnGateCheckTag(ctx, newTag)
	health = vpnGateHealthSnapshot(newTag)
	now := time.Now().Unix()
	if health.State != VpnGateHealthConnecting ||
		health.ConnectingSince < now-5 || health.ConnectingSince > now ||
		health.FailoverDeadline-health.ConnectingSince != 30 {
		t.Fatalf("new node health = %+v", health)
	}
	if got := clientMapping(t, "alice").Exit; got != ClientExitNodePrefix+failoverCandidate.id() {
		t.Fatalf("pin chain-switched inside grace: %s", got)
	}

	// Even judged dead inside the minimum switch interval, the pin
	// does not move again yet.
	killByEgressFailures(newTag, 3)
	if vpnGateAttemptFailover(newTag, "egress failing") {
		t.Fatal("second switch inside minimum interval")
	}
	if got := clientMapping(t, "alice").Exit; got != ClientExitNodePrefix+failoverCandidate.id() {
		t.Fatalf("pin moved inside minimum interval: %s", got)
	}

	// Once the interval has passed and the new node is itself stuck
	// connecting past the timeout, it switches on to the next
	// usable same-country node.
	database.GetDB().Model(model.VpnGateExitSwitch{}).
		Where("client_name = ?", "alice").
		Update("created_at", time.Now().Add(-121*time.Second).Unix())
	entry := vpnGateHealthEntryFor(newTag)
	vpnGateHealthMu.Lock()
	entry.consecFailures = 0
	entry.nextFailoverAttempt = time.Time{}
	vpnGateHealthMu.Unlock()
	setConnectingSince(newTag, time.Now().Add(-121*time.Second))
	vpnGateCheckTag(ctx, newTag)
	if got := clientMapping(t, "alice").Exit; got != ClientExitNodePrefix+failoverOtherJP.id() {
		t.Fatalf("pin after second connecting timeout = %s, want %s",
			got, failoverOtherJP.id())
	}
}

func TestVpnGateConnectingTimeoutNoCandidateFailsClosed(t *testing.T) {
	tag := pinClientToDead(t, true)
	// Only a faster KR node is usable; the JP candidate timed out.
	seedProbeCache(t, failoverKR.id(), "KR", VpnGateTestOK, 10, time.Minute)
	seedProbeCache(t, failoverCandidate.id(), "JP", VpnGateTestTimeout, 0, time.Minute)

	probe := newFakeVpnGateProbe()
	probe.status[tag] = connectingStatus()
	useFakeVpnGateProbe(t, probe)

	since := time.Now().Add(-121 * time.Second)
	setConnectingSince(tag, since)
	vpnGateCheckTag(context.Background(), tag)

	mapping := clientMapping(t, "alice")
	if mapping.Exit != ClientExitNodePrefix+failoverDead.id() {
		t.Fatalf("pin moved without same-country candidate: %s", mapping.Exit)
	}
	if !strings.Contains(mapping.FailoverAlert, "连接超时且无可用同国节点") ||
		!strings.Contains(mapping.FailoverAlert, "fails closed") {
		t.Fatalf("alert = %q", mapping.FailoverAlert)
	}
	exits, err := (&ClientExitService{}).GetClientExits()
	if err != nil {
		t.Fatal(err)
	}
	health := exits.Health["alice"]
	if health.State != VpnGateHealthFailed || health.Category != VpnGateTestTimeout ||
		health.Error != "连接超时" ||
		health.ConnectingSince != since.Unix() ||
		health.FailoverDeadline != since.Add(vpnGateConnectingTimeoutStandby).Unix() {
		t.Fatalf("health = %+v", health)
	}
	if exits.LastSwitch["alice"] != nil {
		t.Fatalf("switch recorded without a switch: %+v", exits.LastSwitch["alice"])
	}
	if _, ok := endpointTags(t)[tag]; !ok {
		t.Fatal("dead pin endpoint removed while failing closed")
	}
}

// The manual selection gets the same connecting-timeout failover,
// and the reused vpngate-jp-1 tag starts clean for the new node.
func TestVpnGateManualConnectingTimeoutSwitches(t *testing.T) {
	seedProbePool(t, []string{"JP"}, true,
		[]probeFixtureNode{failoverDead, failoverCandidate, failoverKR})
	seedProbeCache(t, failoverCandidate.id(), "JP", VpnGateTestOK, 100, time.Minute)
	seedProbeCache(t, failoverKR.id(), "KR", VpnGateTestOK, 10, time.Minute)
	svc := &VpnGateService{}
	if _, err := svc.SetVpnGateSelection("manual", failoverDead.id()); err != nil {
		t.Fatal(err)
	}

	probe := newFakeVpnGateProbe()
	probe.status["vpngate-jp-1"] = connectingStatus()
	useFakeVpnGateProbe(t, probe)

	// Inside grace: no move.
	setConnectingSince("vpngate-jp-1", time.Now().Add(-20*time.Second))
	vpnGateCheckTag(context.Background(), "vpngate-jp-1")
	pool, err := svc.GetVpnGatePool()
	if err != nil {
		t.Fatal(err)
	}
	if pool.Selection.NodeID != failoverDead.id() {
		t.Fatalf("manual pick moved inside grace: %+v", pool.Selection)
	}

	setConnectingSince("vpngate-jp-1", time.Now().Add(-121*time.Second))
	vpnGateCheckTag(context.Background(), "vpngate-jp-1")
	pool, err = svc.GetVpnGatePool()
	if err != nil {
		t.Fatal(err)
	}
	if pool.Selection.NodeID != failoverCandidate.id() ||
		pool.Selection.LastSwitch == nil ||
		!strings.Contains(pool.Selection.LastSwitch.Reason, "connecting timeout") {
		t.Fatalf("selection after connecting timeout = %+v", pool.Selection)
	}
	// Same tag, new node: fresh connecting episode, not judged dead.
	if vpnGateTagDead("vpngate-jp-1") {
		t.Fatal("new manual node inherits dead state behind reused tag")
	}
	health := vpnGateHealthSnapshot("vpngate-jp-1")
	if health.State != VpnGateHealthConnecting || health.ConnectingSince == 0 ||
		health.FailoverDeadline-health.ConnectingSince != 30 {
		t.Fatalf("new manual node health = %+v", health)
	}
}
