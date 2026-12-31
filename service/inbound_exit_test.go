package service

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"

	"github.com/alireza0/s-ui/core"
	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
)

// inboundExitTestService gives a fresh database with the pin table
// migrated by hand -- schema.go registration is the coordinator's -- and
// a core that is not running, so SetInboundExit stores without restarting
// anything.
func inboundExitTestService(t *testing.T) *InboundExitService {
	t.Helper()
	if err := database.InitDB(filepath.Join(t.TempDir(), "test.db")); err != nil {
		t.Fatal(err)
	}
	if err := database.GetDB().AutoMigrate(&model.InboundExit{}); err != nil {
		t.Fatal(err)
	}
	prev := corePtr
	corePtr = core.NewCore()
	t.Cleanup(func() { corePtr = prev })
	return &InboundExitService{}
}

func addInboundRow(t *testing.T, tag string) {
	t.Helper()
	row := model.Inbound{Type: "mixed", Tag: tag, Enable: true, Options: json.RawMessage(`{"listen":"::","listen_port":1080}`)}
	if err := database.GetDB().Create(&row).Error; err != nil {
		t.Fatal(err)
	}
}

func exitOf(t *testing.T, exits *InboundExits, inboundTag string) InboundExitInfo {
	t.Helper()
	for _, info := range exits.Exits {
		if info.InboundTag == inboundTag {
			return info
		}
	}
	t.Fatalf("inbound %s not listed in %+v", inboundTag, exits.Exits)
	return InboundExitInfo{}
}

func TestSetAndGetInboundExit(t *testing.T) {
	s := inboundExitTestService(t)
	addInboundRow(t, "in-a")
	addInboundRow(t, "in-b")
	db := database.GetDB()
	if err := db.Create(&model.Outbound{Type: "direct", Tag: "my-exit", Options: json.RawMessage(`{}`)}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.Endpoint{Type: "wireguard", Tag: "ep-exit", Options: json.RawMessage(`{}`)}).Error; err != nil {
		t.Fatal(err)
	}

	exits, err := s.GetInboundExits()
	if err != nil {
		t.Fatal(err)
	}
	// Unpinned inbounds are listed too, with no exit.
	if info := exitOf(t, exits, "in-a"); info.ExitTag != "" || !info.ExitExists {
		t.Fatalf("unpinned in-a = %+v", info)
	}
	for _, option := range []string{ExitDefault, ExitDirect, FreeNodeTag, ExitVPNGate, "my-exit", "ep-exit"} {
		if !slices.Contains(exits.Options, option) {
			t.Fatalf("options %v missing %s", exits.Options, option)
		}
	}

	// An existing outbound tag, then an existing endpoint tag.
	if exits, err = s.SetInboundExit("in-a", "my-exit"); err != nil {
		t.Fatal(err)
	}
	if info := exitOf(t, exits, "in-a"); info.ExitTag != "my-exit" || !info.ExitExists || info.UpdatedAt == 0 {
		t.Fatalf("in-a pinned to my-exit = %+v", info)
	}
	if exits, err = s.SetInboundExit("in-b", "ep-exit"); err != nil {
		t.Fatal(err)
	}
	if info := exitOf(t, exits, "in-b"); info.ExitTag != "ep-exit" || !info.ExitExists {
		t.Fatalf("in-b pinned to ep-exit = %+v", info)
	}

	// Known exits may be chosen before the object behind the tag exists;
	// they report as not existing, which is what makes generation fail
	// closed until the object appears.
	for _, known := range []string{FreeNodeTag, ExitVPNGate} {
		if exits, err = s.SetInboundExit("in-a", known); err != nil {
			t.Fatalf("pin to absent known exit %s: %v", known, err)
		}
		if info := exitOf(t, exits, "in-a"); info.ExitTag != known || info.ExitExists {
			t.Fatalf("in-a pinned to absent %s = %+v", known, info)
		}
	}

	// An unknown exit is refused and leaves the stored pin alone, as is
	// an unknown inbound.
	if _, err = s.SetInboundExit("in-a", "no-such-exit"); err == nil {
		t.Fatal("unknown exit accepted")
	}
	if _, err = s.SetInboundExit("no-such-inbound", ExitDirect); err == nil {
		t.Fatal("unknown inbound accepted")
	}
	if exits, err = s.GetInboundExits(); err != nil {
		t.Fatal(err)
	}
	if info := exitOf(t, exits, "in-a"); info.ExitTag != ExitVPNGate {
		t.Fatalf("refused pin changed the stored one: %+v", info)
	}

	// "default" and "" both remove the pin.
	if exits, err = s.SetInboundExit("in-a", ExitDefault); err != nil {
		t.Fatal(err)
	}
	if info := exitOf(t, exits, "in-a"); info.ExitTag != "" {
		t.Fatalf("default did not clear the pin: %+v", info)
	}
	if exits, err = s.SetInboundExit("in-b", ""); err != nil {
		t.Fatal(err)
	}
	if info := exitOf(t, exits, "in-b"); info.ExitTag != "" {
		t.Fatalf("empty exit did not clear the pin: %+v", info)
	}
	var count int64
	if err := db.Model(model.InboundExit{}).Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("%d pin rows left after clearing both", count)
	}
}

// exitTestConfig is a minimal config the kernel accepts: two mixed
// inbounds, a direct and a second outbound, the default route rules and
// one operator route rule behind them.
func exitTestConfig() SingBoxConfig {
	rules := make([]json.RawMessage, 0, len(defaultRouteRules)+1)
	for _, rule := range defaultRouteRules {
		rules = append(rules, rule.Rule)
	}
	rules = append(rules, json.RawMessage(`{"domain_suffix":["example.com"],"action":"route","outbound":"direct"}`))
	route, _ := json.Marshal(map[string]any{"rules": rules, "final": "direct"})
	return SingBoxConfig{
		Log: json.RawMessage(`{"level":"error"}`),
		Dns: json.RawMessage(`{"servers":[{"type":"local","tag":"local"}],"final":"local"}`),
		Inbounds: []json.RawMessage{
			json.RawMessage(`{"type":"mixed","tag":"in-a","listen":"127.0.0.1","listen_port":18080}`),
			json.RawMessage(`{"type":"mixed","tag":"in-b","listen":"127.0.0.1","listen_port":18081}`),
		},
		Outbounds: []json.RawMessage{
			json.RawMessage(`{"type":"direct","tag":"direct"}`),
			json.RawMessage(`{"type":"direct","tag":"my-exit"}`),
		},
		Services:  []json.RawMessage{},
		Endpoints: []json.RawMessage{},
		Route:     route,
	}
}

func routeRulesOf(t *testing.T, config SingBoxConfig) []map[string]any {
	t.Helper()
	var route struct {
		Rules []map[string]any `json:"rules"`
		Final string           `json:"final"`
	}
	if err := json.Unmarshal(config.Route, &route); err != nil {
		t.Fatalf("route %s: %v", config.Route, err)
	}
	if route.Final != "direct" {
		t.Fatalf("route.final = %q, want direct kept", route.Final)
	}
	return route.Rules
}

func TestApplyInboundExitRules(t *testing.T) {
	inboundExitTestService(t)
	db := database.GetDB()
	pins := []model.InboundExit{
		{InboundTag: "in-a", ExitTag: "my-exit"},
		// warp-free has no object in the config: fail closed.
		{InboundTag: "in-b", ExitTag: FreeNodeTag},
		// No such inbound in the config: ignored, not a rule naming nothing.
		{InboundTag: "ghost", ExitTag: "direct"},
	}
	if err := db.Create(&pins).Error; err != nil {
		t.Fatal(err)
	}

	config := exitTestConfig()
	if err := applyInboundExitRules(db, &config); err != nil {
		t.Fatal(err)
	}
	rules := routeRulesOf(t, config)
	// The four default guards, the two generated rules, the operator rule.
	if len(rules) != len(defaultRouteRules)+3 {
		t.Fatalf("got %d rules: %v", len(rules), rules)
	}
	for i, guard := range defaultRouteRules {
		var want map[string]any
		if err := json.Unmarshal(guard.Rule, &want); err != nil {
			t.Fatal(err)
		}
		if rules[i]["action"] != want["action"] {
			t.Fatalf("rule %d = %v, want the %s guard kept ahead of the pins", i, rules[i], guard.Name)
		}
	}
	generated := rules[len(defaultRouteRules) : len(defaultRouteRules)+2]
	if generated[0]["action"] != "route" || generated[0]["outbound"] != "my-exit" ||
		!slices.Equal(generated[0]["inbound"].([]any), []any{"in-a"}) {
		t.Fatalf("in-a rule = %v, want route to my-exit", generated[0])
	}
	if generated[1]["action"] != "reject" || generated[1]["outbound"] != nil ||
		!slices.Equal(generated[1]["inbound"].([]any), []any{"in-b"}) {
		t.Fatalf("in-b rule = %v, want reject (exit absent)", generated[1])
	}
	if last := rules[len(rules)-1]; last["outbound"] != "direct" || last["domain_suffix"] == nil {
		t.Fatalf("operator rule = %v, want it kept behind the pins", last)
	}

	// The whole generated config is one the kernel builds.
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := corePtr.CheckConfig(raw); err != nil {
		t.Fatalf("CheckConfig: %v\n%s", err, raw)
	}
}

func TestApplyInboundExitRulesPlacement(t *testing.T) {
	inboundExitTestService(t)
	db := database.GetDB()
	if err := db.Create(&model.InboundExit{InboundTag: "in-a", ExitTag: "my-exit"}).Error; err != nil {
		t.Fatal(err)
	}

	// No route section at all: one is created holding just the pin.
	config := exitTestConfig()
	config.Route = nil
	if err := applyInboundExitRules(db, &config); err != nil {
		t.Fatal(err)
	}
	var route struct {
		Rules []map[string]any `json:"rules"`
	}
	if err := json.Unmarshal(config.Route, &route); err != nil {
		t.Fatal(err)
	}
	if len(route.Rules) != 1 || route.Rules[0]["outbound"] != "my-exit" {
		t.Fatalf("route = %s, want only the generated rule", config.Route)
	}

	// A first rule that already chooses an outbound -- here one with no
	// action, which the kernel reads as route -- keeps nothing ahead of
	// the pin.
	config = exitTestConfig()
	config.Route = json.RawMessage(`{"rules":[{"domain_suffix":["example.com"],"outbound":"direct"}],"final":"direct"}`)
	if err := applyInboundExitRules(db, &config); err != nil {
		t.Fatal(err)
	}
	rules := routeRulesOf(t, config)
	if len(rules) != 2 || rules[0]["outbound"] != "my-exit" || rules[1]["domain_suffix"] == nil {
		t.Fatalf("rules = %v, want the pin first", rules)
	}

	// No pins: the route is left exactly as it was.
	if err := db.Where("inbound_tag = ?", "in-a").Delete(model.InboundExit{}).Error; err != nil {
		t.Fatal(err)
	}
	config = exitTestConfig()
	before := string(config.Route)
	if err := applyInboundExitRules(db, &config); err != nil {
		t.Fatal(err)
	}
	if string(config.Route) != before {
		t.Fatalf("route changed with no pins: %s", config.Route)
	}
}

// Renaming or deleting an inbound through ConfigService.Save carries or
// drops its pin in the same transaction. Maintenance is on so the save's
// start-the-core step stays out of the test.
func TestInboundExitSyncOnRenameAndDelete(t *testing.T) {
	s := inboundExitTestService(t)
	if err := s.SetMaintenance(true); err != nil {
		t.Fatal(err)
	}
	save := func(act string, data string) {
		t.Helper()
		if _, err := s.Save("inbounds", act, json.RawMessage(data), "", "admin", "localhost", ""); err != nil {
			t.Fatalf("save %s %s: %v", act, data, err)
		}
	}
	pin := func(tag string) (model.InboundExit, bool) {
		t.Helper()
		var row model.InboundExit
		err := database.GetDB().Where("inbound_tag = ?", tag).First(&row).Error
		return row, err == nil
	}

	save("new", `{"type":"mixed","tag":"pin-me","listen":"::","listen_port":18082}`)
	if _, err := s.SetInboundExit("pin-me", ExitDirect); err != nil {
		t.Fatal(err)
	}
	var id uint
	if err := database.GetDB().Model(model.Inbound{}).Select("id").Where("tag = ?", "pin-me").Scan(&id).Error; err != nil {
		t.Fatal(err)
	}

	save("edit", `{"id":`+itoa(id)+`,"type":"mixed","tag":"renamed","listen":"::","listen_port":18082}`)
	if _, ok := pin("pin-me"); ok {
		t.Fatal("pin left under the old tag after rename")
	}
	if row, ok := pin("renamed"); !ok || row.ExitTag != ExitDirect {
		t.Fatalf("pin after rename = %+v, %v", row, ok)
	}

	// An orphaned pin under the destination tag does not refuse the
	// rename; the renamed inbound's own pin wins.
	if err := database.GetDB().Create(&model.InboundExit{InboundTag: "dest", ExitTag: FreeNodeTag}).Error; err != nil {
		t.Fatal(err)
	}
	save("edit", `{"id":`+itoa(id)+`,"type":"mixed","tag":"dest","listen":"::","listen_port":18082}`)
	if row, ok := pin("dest"); !ok || row.ExitTag != ExitDirect {
		t.Fatalf("pin after rename onto an orphan = %+v, %v", row, ok)
	}
	if _, ok := pin("renamed"); ok {
		t.Fatal("pin left under renamed after second rename")
	}

	save("del", `"dest"`)
	if _, ok := pin("dest"); ok {
		t.Fatal("pin left after the inbound was deleted")
	}
}
