// Per-inbound exit selection: each inbound may be pinned to one exit --
// direct, the free node (warp-free), the VPN Gate group (exit-vpngate), or
// any other outbound/endpoint tag -- and everything it accepts leaves
// through that exit, ahead of the operator's route rules and route.final.
//
// The pin is not stored as a route rule. It is a mapping row
// (model.InboundExit) that applyInboundExitRules turns into a generated
// rule while the config is built, so the rule can never be edited away in
// the rules page, never goes stale when the exit object is replaced behind
// its tag (free-node mode switches do exactly that), and fails closed --
// a reject rule -- while the exit object does not exist, instead of
// letting the traffic fall through to the default route and leak out of
// the wrong exit.
package service

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
	"github.com/alireza0/s-ui/logger"
	"github.com/alireza0/s-ui/util/common"

	"gorm.io/gorm"
)

// The exits the panel itself manages. They may be chosen before the object
// behind the tag exists (the free node before registration, the VPN Gate
// group before its first fetch, direct after an operator deleted the
// seeded outbound): the mapping is stored and generation fails closed
// until the object appears. Any other tag must already name an outbound
// or an endpoint when it is chosen, so a typo is refused at the save
// instead of quietly rejecting the inbound's traffic later.
const (
	ExitDirect  = "direct"
	ExitVPNGate = "exit-vpngate"

	// ExitDefault is how "no pin, follow the ordinary routing" is named
	// to callers. Choosing it (or "") deletes the mapping.
	ExitDefault = "default"
)

var knownExits = []string{ExitDirect, FreeNodeTag, ExitVPNGate}

type InboundExitService struct {
	ConfigService
}

// InboundExitInfo is one inbound's current exit. ExitTag is "" when the
// inbound has no pin and follows the ordinary routing. ExitExists is
// false when a pin names an object that is not there: generation rejects
// that inbound's traffic until the exit appears.
type InboundExitInfo struct {
	InboundTag string `json:"inbound_tag"`
	ExitTag    string `json:"exit_tag"`
	ExitExists bool   `json:"exit_exists"`
	UpdatedAt  int64  `json:"updated_at,omitempty"`
}

// InboundExits is what GetInboundExits returns: every inbound with its
// current exit, and the exits that may be chosen -- ExitDefault, the
// known exits, then every other outbound/endpoint tag.
type InboundExits struct {
	Exits   []InboundExitInfo `json:"exits"`
	Options []string          `json:"options"`
}

// exitTags lists the tags traffic can be routed to: every outbound and
// endpoint row. It is the stored counterpart of the tag set
// applyInboundExitRules reads out of the built config.
func exitTags(db *gorm.DB) (map[string]bool, error) {
	tags := map[string]bool{}
	for _, table := range []any{model.Outbound{}, model.Endpoint{}} {
		var rows []struct{ Tag string }
		if err := db.Model(table).Select("tag").Scan(&rows).Error; err != nil {
			return nil, err
		}
		for _, row := range rows {
			tags[row.Tag] = true
		}
	}
	return tags, nil
}

// GetInboundExits lists every inbound with its current exit. Inbounds
// without a pin are listed with an empty ExitTag, so the page needs no
// second call to draw its rows.
func (s *InboundExitService) GetInboundExits() (*InboundExits, error) {
	db := database.GetDB()
	var inbounds []model.Inbound
	if err := db.Model(model.Inbound{}).Order("id").Find(&inbounds).Error; err != nil {
		return nil, err
	}
	var mappings []model.InboundExit
	if err := db.Order("inbound_tag").Find(&mappings).Error; err != nil {
		return nil, err
	}
	pinned := make(map[string]model.InboundExit, len(mappings))
	for _, mapping := range mappings {
		pinned[mapping.InboundTag] = mapping
	}
	existing, err := exitTags(db)
	if err != nil {
		return nil, err
	}

	result := &InboundExits{Exits: []InboundExitInfo{}, Options: []string{ExitDefault}}
	result.Options = append(result.Options, knownExits...)
	others := make([]string, 0, len(existing))
	for tag := range existing {
		if !slices.Contains(knownExits, tag) {
			others = append(others, tag)
		}
	}
	slices.Sort(others)
	result.Options = append(result.Options, others...)

	for _, inbound := range inbounds {
		info := InboundExitInfo{InboundTag: inbound.Tag, ExitExists: true}
		if mapping, ok := pinned[inbound.Tag]; ok {
			info.ExitTag = mapping.ExitTag
			info.ExitExists = existing[mapping.ExitTag]
			info.UpdatedAt = mapping.UpdatedAt
		}
		result.Exits = append(result.Exits, info)
	}
	return result, nil
}

// SetInboundExit pins inboundTag to exitTag, or removes the pin when
// exitTag is "" or ExitDefault. The mapping is stored first and the core
// restarted after, the order SetFreeNodeMode uses: a core that is stopped
// or held for maintenance is not an error -- the pin takes effect at the
// next start, and the watchdog starts a stopped core with the stored
// config anyway -- while a restart that fails is reported with the pin
// left stored, never rolled back, so the operator is not told a choice
// was refused when it is in fact saved and merely not live yet.
//
// The restart is a full one rather than the routing hot reload
// (reloadWithStored) that outbound edits use. That reload is detached and
// only logs its failures, and it prepares routing against the rest of the
// stored config, which may hold changes the running core has not taken
// (a held endpoint edit, say). An exit pin is a deliberate operator
// action whose whole point is that traffic moves; it is worth the brief
// disconnect of a restart to know synchronously that it did.
func (s *InboundExitService) SetInboundExit(inboundTag string, exitTag string) (*InboundExits, error) {
	inboundTag = strings.TrimSpace(inboundTag)
	exitTag = strings.TrimSpace(exitTag)
	if inboundTag == "" {
		return nil, common.NewError("an inbound tag is required")
	}
	db := database.GetDB()
	var count int64
	if err := db.Model(model.Inbound{}).Where("tag = ?", inboundTag).Count(&count).Error; err != nil {
		return nil, err
	}
	if count == 0 {
		return nil, common.NewErrorf("inbound [%s] does not exist", inboundTag)
	}
	if exitTag != "" && exitTag != ExitDefault && !slices.Contains(knownExits, exitTag) {
		existing, err := exitTags(db)
		if err != nil {
			return nil, err
		}
		if !existing[exitTag] {
			return nil, common.NewErrorf("exit [%s] is not an outbound or endpoint tag", exitTag)
		}
	}

	err := db.Transaction(func(tx *gorm.DB) error {
		if exitTag == "" || exitTag == ExitDefault {
			return tx.Where("inbound_tag = ?", inboundTag).Delete(model.InboundExit{}).Error
		}
		mapping := model.InboundExit{InboundTag: inboundTag, ExitTag: exitTag, UpdatedAt: time.Now().Unix()}
		var stored model.InboundExit
		err := tx.Where("inbound_tag = ?", inboundTag).First(&stored).Error
		if err == gorm.ErrRecordNotFound {
			return tx.Create(&mapping).Error
		}
		if err != nil {
			return err
		}
		return tx.Model(model.InboundExit{}).Where("id = ?", stored.Id).
			Updates(map[string]any{"exit_tag": exitTag, "updated_at": mapping.UpdatedAt}).Error
	})
	if err != nil {
		return nil, err
	}
	MarkUpdated()

	if s.inMaintenance() || corePtr == nil || !corePtr.IsRunning() {
		return s.GetInboundExits()
	}
	if err := s.RestartCore(); err != nil {
		logger.Warning("inbound exit: restart after pinning ", inboundTag, " to ", exitTag, ": ", err)
		exits, exitsErr := s.GetInboundExits()
		if exitsErr != nil {
			return nil, err
		}
		return exits, common.NewErrorf("exit stored but core restart failed: %v", err)
	}
	return s.GetInboundExits()
}

// inboundExitRule is a generated route rule. The field spellings are the
// kernel's (option/rule.go RawDefaultRule.Inbound, option/rule_action.go
// RuleAction and RouteActionOptions.Outbound): "inbound" takes a list of
// inbound tags, action "route" with "outbound" sends the connection to
// that outbound or endpoint, and action "reject" refuses it.
type inboundExitRule struct {
	Inbound  []string `json:"inbound"`
	Action   string   `json:"action"`
	Outbound string   `json:"outbound,omitempty"`
}

// applyExitRules puts one generated rule per pin -- per-client pins
// first, then per-inbound pins -- into the config's route rules, so a
// client's exit wins over its inbound's pin. It runs in buildConfig
// after the stored rules are in, and only inbound pins whose inbound is
// actually in the config get a rule: a disabled inbound, or one left out
// for having no usable users, is not listening, and a rule naming it
// would name nothing. A pin whose exit is not among the config's
// outbounds/endpoints becomes a reject rule (fail closed, see the file
// comments) -- direct is judged the same way, so deleting the seeded
// direct outbound rejects a direct-pinned inbound instead of rerouting
// it, and a client whose VPN Gate node left the pool is rejected rather
// than falling through to the inbound pin.
//
// Placement: after the leading rules that do not choose an outbound --
// sniff, hijack-dns, resolve, reject, route-options -- and before the
// first rule that does (action "route", "bypass", or no action, which
// the kernel reads as route). The pins therefore win over every operator
// route rule and route.final, which is the point of pinning, but they do
// not jump the guards that stand at the head of the list: the default
// block-private reject still refuses private destinations, DNS is still
// hijacked and answered, and names are still resolved before the check.
// A guard an operator placed below their own route rules is not jumped
// either way by this: those rules already decided the traffic it would
// have seen, and the pins only take their place.
func applyExitRules(db *gorm.DB, config *SingBoxConfig) error {
	inboundTags := rawTags(config.Inbounds)
	exitTagSet := rawTags(config.Outbounds)
	for tag := range rawTags(config.Endpoints) {
		exitTagSet[tag] = true
	}

	// The tables arrive with the schema registration; until then there
	// are no pins and the config is what it was before these features.
	// Refusing to build a config over a missing optional table would
	// keep the core from starting at all.
	generated, err := clientExitRules(db, exitTagSet)
	if err != nil {
		return err
	}
	if db.Migrator().HasTable(&model.InboundExit{}) {
		var mappings []model.InboundExit
		if err := db.Order("inbound_tag").Find(&mappings).Error; err != nil {
			return err
		}
		for _, mapping := range mappings {
			if !inboundTags[mapping.InboundTag] {
				continue
			}
			rule := inboundExitRule{Inbound: []string{mapping.InboundTag}, Action: "reject"}
			if exitTagSet[mapping.ExitTag] {
				rule.Action = "route"
				rule.Outbound = mapping.ExitTag
			}
			encoded, err := json.Marshal(rule)
			if err != nil {
				return err
			}
			generated = append(generated, encoded)
		}
	}
	if len(generated) == 0 {
		return nil
	}

	route := map[string]json.RawMessage{}
	if len(config.Route) > 0 && string(config.Route) != "null" {
		if err := json.Unmarshal(config.Route, &route); err != nil {
			// Not passed through untouched the way ensureDefaultHTTPClient
			// leaves it: dropping the pins silently would send pinned
			// traffic out the default route.
			return common.NewErrorf("route: %v", err)
		}
		if route == nil {
			route = map[string]json.RawMessage{}
		}
	}
	var rules []json.RawMessage
	if raw, ok := route["rules"]; ok && len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &rules); err != nil {
			return common.NewErrorf("route.rules: %v", err)
		}
	}
	at := exitRuleInsertAt(rules)
	merged := make([]json.RawMessage, 0, len(rules)+len(generated))
	merged = append(merged, rules[:at]...)
	merged = append(merged, generated...)
	merged = append(merged, rules[at:]...)
	encodedRules, err := json.Marshal(merged)
	if err != nil {
		return err
	}
	route["rules"] = encodedRules
	config.Route, err = json.Marshal(route)
	return err
}

// applyInboundExitRules is the name this injection had before per-client
// pins joined it; it applies both, client rules first.
func applyInboundExitRules(db *gorm.DB, config *SingBoxConfig) error {
	return applyExitRules(db, config)
}

// exitRuleInsertAt is where the generated rules go: past the leading
// rules that choose no outbound, before the first that does. A rule that
// cannot be read stops the scan -- the generated rules go in front of it
// rather than jump something unknown.
func exitRuleInsertAt(rules []json.RawMessage) int {
	for i, raw := range rules {
		var rule struct {
			Action string `json:"action"`
		}
		if err := json.Unmarshal(raw, &rule); err != nil {
			return i
		}
		switch rule.Action {
		case "sniff", "hijack-dns", "resolve", "reject", "route-options":
			continue
		default:
			// "route", "bypass", "" (the kernel's default is route), and
			// anything else: a terminal choice, or unknown enough not to
			// jump.
			return i
		}
	}
	return len(rules)
}

// rawTags reads the tag of each object in a config list. An object whose
// tag cannot be read names nothing here; the kernel refuses the config
// for it on its own.
func rawTags(objects []json.RawMessage) map[string]bool {
	tags := make(map[string]bool, len(objects))
	for _, object := range objects {
		var named struct {
			Tag string `json:"tag"`
		}
		if json.Unmarshal(object, &named) == nil && named.Tag != "" {
			tags[named.Tag] = true
		}
	}
	return tags
}

// inboundTagBeforeSave reads, ahead of an inbound save, the tag the pin
// table knows the inbound by: for a deletion the tag being deleted (the
// del payload is the bare tag string, see InboundService.Save), for an
// edit the stored tag of the id being edited. A missing row is not an
// error here; the save itself refuses it.
func inboundTagBeforeSave(tx *gorm.DB, act string, data json.RawMessage) (string, error) {
	switch act {
	case "del":
		var tag string
		if err := json.Unmarshal(data, &tag); err != nil {
			return "", err
		}
		return tag, nil
	case "edit":
		var in struct {
			Id uint `json:"id"`
		}
		if err := json.Unmarshal(data, &in); err != nil {
			return "", err
		}
		var old model.Inbound
		err := tx.Model(model.Inbound{}).Select("tag").Where("id = ?", in.Id).First(&old).Error
		if err == gorm.ErrRecordNotFound {
			return "", nil
		}
		return old.Tag, err
	}
	return "", nil
}

// syncInboundExitAfterSave keeps the pin table in step with an inbound
// save that has just succeeded in the same transaction: a deleted
// inbound's pin goes with it, and a renamed inbound's pin follows the
// tag. A failure here fails the whole save, so the two never disagree.
// Creating an inbound needs nothing: a pin left under that tag from
// before the hook existed simply takes effect, as it would for any
// inbound that appears under a pinned tag.
func syncInboundExitAfterSave(tx *gorm.DB, act string, oldTag string, data json.RawMessage) error {
	if oldTag == "" || !tx.Migrator().HasTable(&model.InboundExit{}) {
		return nil
	}
	switch act {
	case "del":
		return tx.Where("inbound_tag = ?", oldTag).Delete(model.InboundExit{}).Error
	case "edit":
		var in struct {
			Tag string `json:"tag"`
		}
		if err := json.Unmarshal(data, &in); err != nil {
			return err
		}
		if in.Tag == "" || in.Tag == oldTag {
			return nil
		}
		var pinned int64
		if err := tx.Model(model.InboundExit{}).Where("inbound_tag = ?", oldTag).Count(&pinned).Error; err != nil {
			return err
		}
		if pinned == 0 {
			// Nothing follows the rename. A pin already standing under the
			// new tag was orphaned -- no inbound held the tag, inbound tags
			// are unique -- and now takes effect on this inbound.
			return nil
		}
		// The renamed pin wins over an orphaned one under the new tag,
		// which would otherwise collide on the unique index and refuse
		// the rename for a row that names no inbound.
		if err := tx.Where("inbound_tag = ?", in.Tag).Delete(model.InboundExit{}).Error; err != nil {
			return err
		}
		return tx.Model(model.InboundExit{}).Where("inbound_tag = ?", oldTag).
			Updates(map[string]any{"inbound_tag": in.Tag, "updated_at": time.Now().Unix()}).Error
	}
	return nil
}
