package service

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/alireza0/s-ui/core"
	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
)

// The auto selection must only ever pick nodes from the configured
// countries, however well a node outside them ranks; an empty country
// list picks from the whole pool.
func TestVpnGateAutoSelectionCountryFilter(t *testing.T) {
	nodes, err := parseVpnGateList(vpnGateFixtureCSV(t, vpnGateFixtureRows(t)), 1)
	if err != nil {
		t.Fatal(err)
	}
	countriesOf := func() []string {
		var countries []string
		for _, node := range selectedVpnGateNodes(nodes) {
			countries = append(countries, node.CountryShort)
		}
		return countries
	}

	// KR only: the one KR node, although three JP nodes and the US node
	// outrank or outnumber it and the limit would take them all.
	applyVpnGateSelection(nodes, &VpnGateConfig{Countries: []string{"KR"}, Limit: 8})
	if got := countriesOf(); !slices.Equal(got, []string{"KR"}) {
		t.Fatalf("KR-only selection countries = %v", got)
	}

	// JP+US: no KR node slips in.
	applyVpnGateSelection(nodes, &VpnGateConfig{Countries: []string{"JP", "US"}, Limit: 8})
	for _, country := range countriesOf() {
		if country != "JP" && country != "US" {
			t.Fatalf("JP+US selection picked a %s node", country)
		}
	}
	if len(selectedVpnGateNodes(nodes)) != 4 {
		t.Fatalf("JP+US selected %d, want 4", len(selectedVpnGateNodes(nodes)))
	}

	// A country with no nodes selects nothing (the group is block,
	// never a node from another country).
	applyVpnGateSelection(nodes, &VpnGateConfig{Countries: []string{"ZZ"}, Limit: 8})
	if len(selectedVpnGateNodes(nodes)) != 0 {
		t.Fatalf("ZZ selection = %v, want none", countriesOf())
	}

	// Empty means every country.
	applyVpnGateSelection(nodes, &VpnGateConfig{Limit: 8})
	if len(selectedVpnGateNodes(nodes)) != 5 {
		t.Fatalf("all-countries selected %d, want 5", len(selectedVpnGateNodes(nodes)))
	}
}

func addClientRow(t *testing.T, name string) model.Client {
	t.Helper()
	row := model.Client{
		Enable: true, Name: name,
		Config: json.RawMessage(`{}`), Inbounds: json.RawMessage(`[]`), Links: json.RawMessage(`[]`),
	}
	if err := database.GetDB().Create(&row).Error; err != nil {
		t.Fatal(err)
	}
	return row
}

type clientExitView struct {
	Exit       string
	ExitExists bool
	Offline    bool
}

func clientExitOf(t *testing.T, exits *ClientExits, name string) clientExitView {
	t.Helper()
	exit, ok := exits.Exits[name]
	if !ok {
		t.Fatalf("client %s not listed in %+v", name, exits.Exits)
	}
	return clientExitView{
		Exit:       exit,
		ExitExists: exits.ExitExists[name],
		Offline:    exits.Offline[name],
	}
}

// The frontend reads obj.exits[name] and obj.offline[name], so both
// must marshal as JSON objects keyed by client name (exits values are
// strings), never as an array or null.
func assertClientExitsJSONShape(t *testing.T, exits *ClientExits) {
	t.Helper()
	raw, err := json.Marshal(exits)
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("client exits JSON %s: %v", raw, err)
	}
	var exitsMap map[string]string
	if err := json.Unmarshal(obj["exits"], &exitsMap); err != nil || exitsMap == nil {
		t.Fatalf("exits is not a Record<string,string>: %s", raw)
	}
	var offlineMap map[string]bool
	if err := json.Unmarshal(obj["offline"], &offlineMap); err != nil || offlineMap == nil {
		t.Fatalf("offline is not a Record<string,boolean>: %s", raw)
	}
	var exitExistsMap map[string]bool
	if err := json.Unmarshal(obj["exit_exists"], &exitExistsMap); err != nil || exitExistsMap == nil {
		t.Fatalf("exit_exists is not a Record<string,boolean>: %s", raw)
	}
}

func endpointTags(t *testing.T) map[string]model.Endpoint {
	t.Helper()
	var endpoints []model.Endpoint
	if err := database.GetDB().Find(&endpoints).Error; err != nil {
		t.Fatal(err)
	}
	tags := map[string]model.Endpoint{}
	for _, endpoint := range endpoints {
		tags[endpoint.Tag] = endpoint
	}
	return tags
}

// Per-client node pins end to end: nodes outside the auto countries/limit
// materialise as their own endpoints beside the group, several clients
// hold several nodes, a refresh keeps them while the nodes are listed,
// and a refresh without them removes the endpoints, keeps the pins and
// reports them offline -- fail-closed, no substitute node.
func TestClientExitVpnGateNodeLifecycle(t *testing.T) {
	initVpnGateTestDB(t)
	addClientRow(t, "alice")
	addClientRow(t, "bob")
	addClientRow(t, "carol")
	if err := database.GetDB().Create(&model.Endpoint{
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
	// Auto group: the single best JP node only.
	if len(status.Selected) != 1 || status.Selected[0].CountryShort != "JP" {
		t.Fatalf("auto selected = %+v", status.Selected)
	}

	s := &ClientExitService{}
	exits, err := s.GetClientExits()
	if err != nil {
		t.Fatal(err)
	}
	assertClientExitsJSONShape(t, exits)
	if info := clientExitOf(t, exits, "alice"); info.Exit != "" || !info.ExitExists || info.Offline {
		t.Fatalf("unpinned alice = %+v", info)
	}
	for _, option := range []string{ExitDirect, FreeNodeTag, ExitVPNGate} {
		if !slices.Contains(exits.Options, option) {
			t.Fatalf("options %v missing %s", exits.Options, option)
		}
	}

	// Validation: unknown values, malformed node references, a node
	// outside the pool and an unknown client are all refused and store
	// nothing.
	for _, bad := range []string{"default", "my-exit", "vpngate:", "vpngate:noip", "vpngate:|203.0.113.31",
		"vpngate:gone|203.0.113.99"} {
		if _, err := s.SetClientExit("alice", bad); err == nil {
			t.Fatalf("exit %q accepted", bad)
		}
	}
	if _, err := s.SetClientExit("nobody", ExitDirect); err == nil {
		t.Fatal("unknown client accepted")
	}
	if exits, err = s.GetClientExits(); err != nil {
		t.Fatal(err)
	}
	if info := clientExitOf(t, exits, "alice"); info.Exit != "" {
		t.Fatalf("refused pins stored something: %+v", info)
	}

	// Alice pins the US node and bob the KR node: both outside the JP
	// auto selection and its limit of 1.
	usExit := "vpngate:vpn-example-us-cloud|203.0.113.31"
	krExit := "vpngate:vpn-example-kr-volunteer|203.0.113.21"
	if exits, err = s.SetClientExit("alice", usExit); err != nil {
		t.Fatal(err)
	}
	assertClientExitsJSONShape(t, exits)
	if info := clientExitOf(t, exits, "alice"); info.Exit != usExit || !info.ExitExists || info.Offline {
		t.Fatalf("alice pinned to US node = %+v", info)
	}
	if exits, err = s.SetClientExit("bob", krExit); err != nil {
		t.Fatal(err)
	}
	// Named exits are accepted as-is.
	if exits, err = s.SetClientExit("carol", ExitVPNGate); err != nil {
		t.Fatal(err)
	}
	if info := clientExitOf(t, exits, "carol"); info.Exit != ExitVPNGate || !info.ExitExists {
		t.Fatalf("carol pinned to group = %+v", info)
	}

	tags := endpointTags(t)
	usTag := vpnGateUserEndpointTag("vpn-example-us-cloud|203.0.113.31")
	krTag := vpnGateUserEndpointTag("vpn-example-kr-volunteer|203.0.113.21")
	for _, tag := range []string{usTag, krTag} {
		endpoint, ok := tags[tag]
		if !ok {
			t.Fatalf("per-client endpoint %s not materialised; have %v", tag, tags)
		}
		if endpoint.Type != "openvpn-client" || !vpnGateUserManagedEndpoint(endpoint) ||
			!strings.Contains(string(endpoint.Options), `"detour":"`+FreeNodeTag+`"`) {
			t.Fatalf("per-client endpoint %s = %s %s %s", tag, endpoint.Type, endpoint.Options, endpoint.Ext)
		}
	}
	// The group still holds only its auto node, and neither per-client
	// endpoint joined it.
	var group model.Outbound
	if err := database.GetDB().Where("tag = ?", VpnGateExitTag).First(&group).Error; err != nil {
		t.Fatal(err)
	}
	if group.Type != "urltest" || strings.Contains(string(group.Options), usTag) ||
		strings.Contains(string(group.Options), krTag) {
		t.Fatalf("group after client pins = %s %s", group.Type, group.Options)
	}
	if status, err = pool.GetVpnGatePool(); err != nil {
		t.Fatal(err)
	} else if !status.Materialized || len(status.Selected) != 1 {
		t.Fatalf("pool status after client pins: materialized=%v selected=%+v", status.Materialized, status.Selected)
	}

	// A refresh listing the same nodes keeps both per-client endpoints
	// and the group.
	if _, err := pool.RefreshVpnGate(context.Background()); err != nil {
		t.Fatal(err)
	}
	tags = endpointTags(t)
	if tags[usTag].Tag == "" || tags[krTag].Tag == "" {
		t.Fatalf("refresh dropped per-client endpoints: %v", tags)
	}

	// Manual selection of another node must not delete them either.
	if _, err := pool.SetVpnGateSelection("manual", "vpn-example-jp-fiber|203.0.113.11"); err != nil {
		t.Fatal(err)
	}
	tags = endpointTags(t)
	if tags[usTag].Tag == "" || tags[krTag].Tag == "" {
		t.Fatalf("manual selection dropped per-client endpoints: %v", tags)
	}
	if _, err := pool.SetVpnGateSelection("auto", ""); err != nil {
		t.Fatal(err)
	}

	// Refresh without the US and KR rows: endpoints removed, pins kept
	// and reported offline, and the generated rules reject.
	rows := vpnGateFixtureRows(t)[:3] // JP rows only
	vpnGateFetch = func(ctx context.Context) ([]byte, error) {
		return vpnGateFixtureCSV(t, rows), nil
	}
	if _, err := pool.RefreshVpnGate(context.Background()); err != nil {
		t.Fatal(err)
	}
	tags = endpointTags(t)
	if _, ok := tags[usTag]; ok {
		t.Fatal("offline US endpoint kept after refresh")
	}
	if _, ok := tags[krTag]; ok {
		t.Fatal("offline KR endpoint kept after refresh")
	}
	if exits, err = s.GetClientExits(); err != nil {
		t.Fatal(err)
	}
	assertClientExitsJSONShape(t, exits)
	for name, exit := range map[string]string{"alice": usExit, "bob": krExit} {
		info := clientExitOf(t, exits, name)
		if info.Exit != exit || info.ExitExists || !info.Offline || !exits.Offline[name] {
			t.Fatalf("offline %s = %+v (offline map %v)", name, info, exits.Offline)
		}
	}
	config := exitTestConfig()
	if err := applyExitRules(database.GetDB(), &config); err != nil {
		t.Fatal(err)
	}
	rules := routeRulesOf(t, config)
	generated := rules[len(defaultRouteRules) : len(defaultRouteRules)+3]
	// alice, bob (offline nodes) reject; carol routes to the group,
	// which is absent from this config, so she rejects too -- nobody
	// falls through to direct.
	for _, rule := range generated {
		if rule["action"] != "reject" || rule["outbound"] != nil {
			t.Fatalf("generated rule = %v, want reject", rule)
		}
	}

	// Re-stating the offline pin is accepted (the rename flow re-sends
	// it); pinning a different absent node is not.
	if _, err := s.SetClientExit("alice", usExit); err != nil {
		t.Fatalf("re-stating offline pin refused: %v", err)
	}
	if _, err := s.SetClientExit("alice", krExit); err == nil {
		t.Fatal("pinning an absent node accepted")
	}

	// Clearing removes the pin; the other pins stand.
	if exits, err = s.SetClientExit("alice", ""); err != nil {
		t.Fatal(err)
	}
	if info := clientExitOf(t, exits, "alice"); info.Exit != "" || info.Offline {
		t.Fatalf("cleared alice = %+v", info)
	}
	if info := clientExitOf(t, exits, "bob"); info.Exit != krExit || !info.Offline {
		t.Fatalf("bob after alice cleared = %+v", info)
	}
}

// Generated rule placement and priority: guards first, then client
// rules, then inbound rules, then operator rules; a client pin beats
// the inbound pin, and a missing exit object rejects instead of falling
// through to the inbound pin or direct.
func TestApplyClientExitRulesPriority(t *testing.T) {
	inboundExitTestService(t)
	db := database.GetDB()
	if err := db.Create(&model.InboundExit{InboundTag: "in-a", ExitTag: "my-exit"}).Error; err != nil {
		t.Fatal(err)
	}
	pins := []model.ClientExit{
		{ClientName: "alice", Exit: ExitDirect},
		// warp-free has no object in the config: reject, not the
		// inbound pin behind it.
		{ClientName: "bob", Exit: FreeNodeTag},
	}
	if err := db.Create(&pins).Error; err != nil {
		t.Fatal(err)
	}

	config := exitTestConfig()
	if err := applyExitRules(db, &config); err != nil {
		t.Fatal(err)
	}
	rules := routeRulesOf(t, config)
	if len(rules) != len(defaultRouteRules)+4 {
		t.Fatalf("got %d rules: %v", len(rules), rules)
	}
	for i, guard := range defaultRouteRules {
		var want map[string]any
		if err := json.Unmarshal(guard.Rule, &want); err != nil {
			t.Fatal(err)
		}
		if rules[i]["action"] != want["action"] {
			t.Fatalf("rule %d = %v, want the %s guard ahead of the pins", i, rules[i], guard.Name)
		}
	}
	generated := rules[len(defaultRouteRules) : len(defaultRouteRules)+3]
	if generated[0]["action"] != "route" || generated[0]["outbound"] != "direct" ||
		!slices.Equal(generated[0]["auth_user"].([]any), []any{"alice"}) {
		t.Fatalf("alice rule = %v, want auth_user route to direct", generated[0])
	}
	if generated[1]["action"] != "reject" ||
		!slices.Equal(generated[1]["auth_user"].([]any), []any{"bob"}) {
		t.Fatalf("bob rule = %v, want auth_user reject (exit absent)", generated[1])
	}
	if generated[2]["action"] != "route" || generated[2]["outbound"] != "my-exit" ||
		!slices.Equal(generated[2]["inbound"].([]any), []any{"in-a"}) {
		t.Fatalf("inbound rule = %v, want it behind the client rules", generated[2])
	}
	if last := rules[len(rules)-1]; last["domain_suffix"] == nil {
		t.Fatalf("operator rule = %v, want it behind the pins", last)
	}

	// The whole generated config, auth_user rules included, is one the
	// kernel builds.
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := corePtr.CheckConfig(raw); err != nil {
		t.Fatalf("CheckConfig: %v\n%s", err, raw)
	}
}

// Renaming a client through ConfigService.Save carries its pin to the
// new name, deleting drops it (and its per-client endpoint), and a
// client created under a name with an orphaned pin does not inherit it.
func TestClientExitSyncOnRenameAndDelete(t *testing.T) {
	initVpnGateTestDB(t)
	corePtr = core.NewCore()
	s := &ClientExitService{}
	if err := s.SetMaintenance(true); err != nil {
		t.Fatal(err)
	}
	alice := addClientRow(t, "alice")
	bob := addClientRow(t, "bob")
	if err := database.GetDB().Create(&model.Endpoint{
		Type: "warp-free", Tag: FreeNodeTag, Options: json.RawMessage(`{}`),
	}).Error; err != nil {
		t.Fatal(err)
	}
	pool := &VpnGateService{}
	if _, err := pool.SetVpnGateConfig(VpnGateConfig{Enabled: true, Limit: 1, RefreshHours: 6}); err != nil {
		t.Fatal(err)
	}
	body := vpnGateFixtureCSV(t, vpnGateFixtureRows(t))
	vpnGateFetch = func(ctx context.Context) ([]byte, error) { return body, nil }
	if _, err := pool.RefreshVpnGate(context.Background()); err != nil {
		t.Fatal(err)
	}
	usExit := "vpngate:vpn-example-us-cloud|203.0.113.31"
	if _, err := s.SetClientExit("alice", usExit); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetClientExit("bob", ExitDirect); err != nil {
		t.Fatal(err)
	}
	usTag := vpnGateUserEndpointTag("vpn-example-us-cloud|203.0.113.31")
	if endpointTags(t)[usTag].Tag == "" {
		t.Fatal("alice's endpoint not materialised before rename")
	}

	save := func(act string, data string) {
		t.Helper()
		if _, err := s.Save("clients", act, json.RawMessage(data), "", "admin", "localhost", ""); err != nil {
			t.Fatalf("save %s %s: %v", act, data, err)
		}
		detached.Wait()
	}
	pin := func(name string) (model.ClientExit, bool) {
		t.Helper()
		var row model.ClientExit
		err := database.GetDB().Where("client_name = ?", name).First(&row).Error
		return row, err == nil
	}

	save("edit", `{"id":`+itoa(alice.Id)+`,"enable":true,"name":"alice2","inbounds":[],"links":[],"config":{}}`)
	if _, ok := pin("alice"); ok {
		t.Fatal("pin left under the old name after rename")
	}
	if row, ok := pin("alice2"); !ok || row.Exit != usExit {
		t.Fatalf("pin after rename = %+v, %v", row, ok)
	}
	// The frontend re-sends the exit under the new name; accepted, and
	// the endpoint stands.
	if _, err := s.SetClientExit("alice2", usExit); err != nil {
		t.Fatalf("re-sending exit under new name: %v", err)
	}
	if endpointTags(t)[usTag].Tag == "" {
		t.Fatal("endpoint lost across rename")
	}

	// Deleting bob drops his pin; deleting alice2 drops hers and the
	// endpoint only she referenced.
	save("del", itoa(bob.Id))
	if _, ok := pin("bob"); ok {
		t.Fatal("pin left after bob was deleted")
	}
	save("del", itoa(alice.Id))
	if _, ok := pin("alice2"); ok {
		t.Fatal("pin left after alice2 was deleted")
	}
	if _, ok := endpointTags(t)[usTag]; ok {
		t.Fatal("per-client endpoint left after its only client was deleted")
	}

	// An orphaned pin under a name a new client takes is cleared, not
	// inherited.
	if err := database.GetDB().Create(&model.ClientExit{ClientName: "carol", Exit: ExitDirect}).Error; err != nil {
		t.Fatal(err)
	}
	save("new", `{"enable":true,"name":"carol","inbounds":[],"links":[],"config":{}}`)
	if _, ok := pin("carol"); ok {
		t.Fatal("new client inherited an orphaned pin")
	}
}
