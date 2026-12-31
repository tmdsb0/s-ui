package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/alireza0/s-ui/core"
	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
)

// Manual selection end to end over the fixture pool: pin the datacenter
// US node (auto ranking would cut it), see a single-member selector,
// refresh with the node gone and see the pick kept with a block group,
// then return to auto and see the urltest group back.
func TestVpnGateManualSelectionLifecycle(t *testing.T) {
	initVpnGateTestDB(t)
	service := &VpnGateService{}
	body := vpnGateFixtureCSV(t, vpnGateFixtureRows(t))
	vpnGateFetch = func(ctx context.Context) ([]byte, error) { return body, nil }
	warp := &model.Endpoint{Type: "warp-free", Tag: FreeNodeTag, Options: json.RawMessage(`{}`)}
	if err := database.GetDB().Create(warp).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := service.SetVpnGateConfig(VpnGateConfig{Enabled: true, Limit: 2, RefreshHours: 6}); err != nil {
		t.Fatal(err)
	}
	status, err := service.RefreshVpnGate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if status.Selection.Mode != "auto" || !status.Selection.Online || status.Selection.NodeID != "" {
		t.Fatalf("auto selection = %+v", status.Selection)
	}
	if len(status.Nodes) != 5 {
		t.Fatalf("nodes = %d, want the whole pool", len(status.Nodes))
	}
	var usID string
	for _, node := range status.Nodes {
		if node.ID == "" {
			t.Fatalf("node row without stable id: %+v", node)
		}
		if node.Selected {
			t.Fatalf("auto mode marks %s selected", node.ID)
		}
		if node.CountryShort == "US" {
			usID = node.ID
		}
	}
	if usID != "vpn-example-us-cloud|203.0.113.31" {
		t.Fatalf("stable id = %q", usID)
	}

	// Bad picks are refused before anything is stored.
	if _, err := service.SetVpnGateSelection("manual", ""); err == nil {
		t.Fatal("manual without node_id accepted")
	}
	if _, err := service.SetVpnGateSelection("manual", "gone|203.0.113.99"); err == nil {
		t.Fatal("manual pick outside the pool accepted")
	}
	if _, err := service.SetVpnGateSelection("pinned", usID); err == nil {
		t.Fatal("unknown selection mode accepted")
	}

	// Pin the US node: one endpoint, selector group defaulting to it,
	// overriding the auto limit/country ranking.
	status, err = service.SetVpnGateSelection("manual", usID)
	if err != nil {
		t.Fatal(err)
	}
	if status.Selection.Mode != "manual" || status.Selection.NodeID != usID ||
		status.Selection.IP != "203.0.113.31" || status.Selection.Country != "US" || !status.Selection.Online {
		t.Fatalf("manual selection = %+v", status.Selection)
	}
	if len(status.Selected) != 1 || status.Selected[0].ID != usID || !status.Selected[0].Selected {
		t.Fatalf("manual selected = %+v", status.Selected)
	}
	if !status.Materialized || !strings.Contains(status.Note, "pinned") {
		t.Fatalf("manual status materialized=%v note=%q", status.Materialized, status.Note)
	}
	var exit model.Outbound
	if err := database.GetDB().Where("tag = ?", VpnGateExitTag).First(&exit).Error; err != nil {
		t.Fatal(err)
	}
	if exit.Type != "selector" || !strings.Contains(string(exit.Options), `"default":"vpngate-us-1"`) {
		t.Fatalf("manual group = %s %s", exit.Type, exit.Options)
	}
	var managed int64
	database.GetDB().Model(&model.Endpoint{}).Where("tag LIKE ?", vpnGateTagPrefix+"%").Count(&managed)
	if managed != 1 {
		t.Fatalf("managed endpoints in manual = %d, want 1", managed)
	}

	// The pin survives a refresh that still lists the node (same stable
	// id, selector kept).
	status, err = service.RefreshVpnGate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if status.Selection.Mode != "manual" || !status.Selection.Online || len(status.Selected) != 1 {
		t.Fatalf("selection after refresh = %+v selected=%+v", status.Selection, status.Selected)
	}

	// Refresh with the pinned node gone: the pick is kept, online=false,
	// the group is block and nothing is substituted.
	rows := vpnGateFixtureRows(t)[:4] // drop the US row
	vpnGateFetch = func(ctx context.Context) ([]byte, error) {
		return vpnGateFixtureCSV(t, rows), nil
	}
	status, err = service.RefreshVpnGate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if status.Selection.Mode != "manual" || status.Selection.NodeID != usID || status.Selection.Online ||
		status.Selection.IP != "203.0.113.31" || status.Selection.Country != "US" {
		t.Fatalf("offline selection = %+v", status.Selection)
	}
	if len(status.Selected) != 0 || !status.Materialized {
		t.Fatalf("offline selected=%+v materialized=%v", status.Selected, status.Materialized)
	}
	if !strings.Contains(status.Note, "no longer in the pool") || !strings.Contains(status.Note, "fail-closed") {
		t.Fatalf("offline note = %q", status.Note)
	}
	if err := database.GetDB().Where("tag = ?", VpnGateExitTag).First(&exit).Error; err != nil {
		t.Fatal(err)
	}
	if exit.Type != "block" {
		t.Fatalf("offline group = %s, want block", exit.Type)
	}
	database.GetDB().Model(&model.Endpoint{}).Where("tag LIKE ?", vpnGateTagPrefix+"%").Count(&managed)
	if managed != 0 {
		t.Fatalf("managed endpoints offline = %d, want 0", managed)
	}
	for _, node := range status.Nodes {
		if node.Selected {
			t.Fatalf("offline manual marks %s selected", node.ID)
		}
	}

	// Back to auto: ranked urltest group over the remaining pool.
	status, err = service.SetVpnGateSelection("auto", "")
	if err != nil {
		t.Fatal(err)
	}
	if status.Selection.Mode != "auto" || len(status.Selected) != 2 {
		t.Fatalf("back-to-auto selection=%+v selected=%+v", status.Selection, status.Selected)
	}
	if err := database.GetDB().Where("tag = ?", VpnGateExitTag).First(&exit).Error; err != nil {
		t.Fatal(err)
	}
	if exit.Type != "urltest" {
		t.Fatalf("auto group = %s, want urltest", exit.Type)
	}
}

// The manual selector group (and the offline block group) assembled with
// the pinned endpoint must pass the core's own config check.
func TestVpnGateManualGroupCheckConfig(t *testing.T) {
	t.Setenv("SUI_DB_FOLDER", t.TempDir())
	node := model.VpnGateNode{
		Hostname: "vpn-example-us-cloud", IP: "203.0.113.31", CountryShort: "US",
		Tag: "vpngate-us-1", OpenVPNConfig: vpnGateTestConfig(t, "203.0.113.31", ""),
	}
	endpoint, err := vpnGateEndpoint(node)
	if err != nil {
		t.Fatal(err)
	}
	endpointJSON, err := endpoint.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	group, err := vpnGateExitOutboundMode([]string{node.Tag}, true)
	if err != nil {
		t.Fatal(err)
	}
	groupJSON, err := group.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	config := `{"log":{"level":"error"},` +
		`"dns":{"servers":[{"type":"local","tag":"local"}]},` +
		`"endpoints":[{"type":"warp","tag":"warp-free"},` + string(endpointJSON) + `],` +
		`"outbounds":[` + string(groupJSON) + `,{"type":"direct","tag":"direct"}],` +
		`"route":{"final":"exit-vpngate","default_domain_resolver":"local"}}`
	if err := core.NewCore().CheckConfig([]byte(config)); err != nil {
		t.Fatalf("CheckConfig manual selector: %v\nconfig: %s", err, config)
	}
}
