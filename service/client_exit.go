// Per-client exit selection: each client (employee) may be pinned to one
// exit -- direct, the free node (warp-free), the VPN Gate group
// (exit-vpngate), or one specific VPN Gate pool node
// (vpngate:<hostname>|<ip>) -- and everything that client accepts, on any
// inbound, leaves through that exit, ahead of the inbound's own pin, the
// operator's route rules and route.final. A client with no pin follows
// the inbound pin and ordinary routing exactly as before.
//
// The pin is client-level, not client+inbound: client names are globally
// unique (validateClientName) and the core knows a client's connections
// by that name -- it is their auth_user on every inbound -- so one
// generated auth_user rule per pin covers the client everywhere.
//
// Like the inbound pin it is a mapping row (model.ClientExit) turned into
// a generated rule while the config is built (applyExitRules in
// inbound_exit.go, client rules first), never a stored route rule, and it
// fails closed -- a reject rule -- while the exit object does not exist:
// direct/warp-free/exit-vpngate with no object behind the tag, or a
// referenced VPN Gate node that is no longer in the pool (its endpoint is
// removed on refresh; the mapping is kept and reported offline). The one
// move that happens without the operator is same-country automatic
// failover (service/vpngate_failover.go): a pinned node judged dead, or
// gone from the pool, is replaced by the best usable node of the same
// country when auto_failover is on, and the switch is recorded and
// reported as last_switch -- never another country, never direct, and
// with no candidate the pin stays put, fails closed, and alerts.
//
// A referenced pool node materialises as its own managed openvpn-client
// endpoint (tag vpngate-user-<hash of the node id>, detour warp-free),
// even when the auto selection's countries/limit or the manual pick did
// not choose it. Several clients may reference several nodes; each
// distinct node gets one endpoint. Materialisation is gated the same way
// the exit-vpngate group is -- pool enabled and warp-free present --
// because the endpoint detours through warp-free, and a disabled pool
// must not keep a VPN Gate egress alive. While gated off the mapping is
// stored and generation rejects the client's traffic.
package service

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
	"github.com/alireza0/s-ui/logger"
	"github.com/alireza0/s-ui/util/common"

	"gorm.io/gorm"
)

// ClientExitNodePrefix prefixes the contract value naming one VPN Gate
// pool node: "vpngate:<hostname>|<ip>", the stable node id
// getVpnGatePool reports with this prefix in front.
const ClientExitNodePrefix = "vpngate:"

type ClientExitService struct {
	ConfigService
}

// ClientExits is what GetClientExits returns, in the frontend's shape:
// Exits maps every client name to its current exit contract value (""
// when the client has no pin and follows the inbound pin / ordinary
// routing), and Offline maps a client name to true only for a
// vpngate:<node> pin whose node is no longer in the pool; the pin is
// kept and fails closed, it is not moved to another node. ExitExists
// maps every client name to false when its pin names an object that is
// not there (generation rejects that client's traffic until it
// appears), true otherwise. Options lists the named exits that may be
// chosen (a specific pool node is chosen as "vpngate:<hostname>|<ip>"
// from getVpnGatePool's nodes, and "" clears the pin).
type ClientExits struct {
	Exits      map[string]string `json:"exits"`
	Options    []string          `json:"options"`
	ExitExists map[string]bool   `json:"exit_exists"`
	Offline    map[string]bool   `json:"offline"`
	// Health maps every client name to its pinned exit's health
	// (same shape as getVpnGatePool's node health): a vpngate:<node>
	// pin reports that node's live endpoint health, or its persisted
	// probe-cache state while the core is stopped; an exit-vpngate
	// pin the best selected node's; an offline pin failed with the
	// reason; direct/warp-free/unpinned clients unknown.
	Health map[string]VpnGateHealth `json:"health"`
	// Current maps a vpngate:<node>-pinned client to the node it is
	// on right now (after any automatic failover): its stable id,
	// country, last measured exit IP, and the failover alert while
	// the node is dead but unreplaced. Clients without a node pin
	// have no entry.
	Current map[string]ClientExitCurrent `json:"current"`
	// LastSwitch maps a client to its most recent automatic
	// same-country failover, when one has happened.
	LastSwitch map[string]*VpnGateSwitchInfo `json:"last_switch"`
}

// ClientExitCurrent is a node pin's current node as GetClientExits
// reports it.
type ClientExitCurrent struct {
	NodeID  string `json:"node_id"`
	Country string `json:"country"`
	ExitIP  string `json:"exit_ip"`
	Alert   string `json:"alert,omitempty"`
}

// parseClientExitNode reads a "vpngate:<hostname>|<ip>" contract value
// into the pool node id it names, normalised the way vpnGateNodeID
// spells it (hostname lower-cased). ok is false for any other value,
// including a malformed node reference.
func parseClientExitNode(exit string) (nodeID string, ok bool) {
	rest, found := strings.CutPrefix(exit, ClientExitNodePrefix)
	if !found {
		return "", false
	}
	hostname, ip, found := strings.Cut(rest, "|")
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	ip = strings.TrimSpace(ip)
	if !found || hostname == "" || ip == "" || strings.Contains(ip, "|") {
		return "", false
	}
	return hostname + "|" + ip, true
}

// clientExitTargetTag is the outbound/endpoint tag a pin's generated
// rule routes to. ok is false for a stored value the API would never
// have accepted (a hand-edited row); generation rejects such a client
// rather than guessing an exit for it.
func clientExitTargetTag(exit string) (tag string, ok bool) {
	switch exit {
	case ExitDirect, FreeNodeTag, ExitVPNGate:
		return exit, true
	}
	if nodeID, isNode := parseClientExitNode(exit); isNode {
		return vpnGateUserEndpointTag(nodeID), true
	}
	return "", false
}

// vpnGateUserEndpointTag derives a referenced node's endpoint tag from
// its stable id, so the tag survives refreshes and pool reordering and
// can never collide with the group's vpngate-<country>-<n> tags.
func vpnGateUserEndpointTag(nodeID string) string {
	sum := sha256.Sum256([]byte(nodeID))
	return vpnGateTagPrefix + "user-" + hex.EncodeToString(sum[:8])
}

// referencedVpnGateNodeIDs lists the distinct pool nodes per-client pins
// reference. A missing pin table (before the schema registration
// reaches a database) references nothing.
func referencedVpnGateNodeIDs(db *gorm.DB) ([]string, error) {
	if !db.Migrator().HasTable(&model.ClientExit{}) {
		return nil, nil
	}
	var mappings []model.ClientExit
	if err := db.Order("client_name").Find(&mappings).Error; err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var nodeIDs []string
	for _, mapping := range mappings {
		if nodeID, ok := parseClientExitNode(mapping.Exit); ok && !seen[nodeID] {
			seen[nodeID] = true
			nodeIDs = append(nodeIDs, nodeID)
		}
	}
	return nodeIDs, nil
}

// vpnGateUserEndpoints builds the managed endpoint for every referenced
// node that is present in pool. A referenced node absent from the pool
// builds nothing: refresh removes its old endpoint and the client's
// generated rule rejects (offline, fail-closed). The endpoint is the
// group's endpoint construction (openvpn-client, detour warp-free) under
// the per-client tag and marker, so refresh can tell the two sets apart.
func vpnGateUserEndpoints(db *gorm.DB, pool []model.VpnGateNode) ([]*model.Endpoint, error) {
	nodeIDs, err := referencedVpnGateNodeIDs(db)
	if err != nil || len(nodeIDs) == 0 {
		return nil, err
	}
	byID := make(map[string]model.VpnGateNode, len(pool))
	for _, node := range pool {
		byID[vpnGateNodeID(node)] = node
	}
	endpoints := []*model.Endpoint{}
	for _, nodeID := range nodeIDs {
		node, present := byID[nodeID]
		if !present {
			continue
		}
		node.Tag = vpnGateUserEndpointTag(nodeID)
		endpoint, err := vpnGateEndpoint(node)
		if err != nil {
			return nil, err
		}
		ext, err := json.Marshal(map[string]string{"managed": "vpngate-client", "node_id": nodeID})
		if err != nil {
			return nil, err
		}
		endpoint.Ext = ext
		endpoints = append(endpoints, endpoint)
	}
	return endpoints, nil
}

// syncClientVpnGateEndpoints reconciles the per-client endpoints with
// the pins and the stored pool, inside tx: referenced nodes present in
// the pool get an endpoint (when the pool is enabled and warp-free
// exists, the same gate as the group), every other per-client endpoint
// is removed. It reports whether anything changed. A foreign object
// holding a needed tag refuses the whole transaction, as in
// storeVpnGatePool, rather than being overwritten.
func syncClientVpnGateEndpoints(tx *gorm.DB) (bool, error) {
	var pool []model.VpnGateNode
	if tx.Migrator().HasTable(&model.VpnGateNode{}) {
		if err := tx.Find(&pool).Error; err != nil {
			return false, err
		}
	}
	desired, err := vpnGateUserEndpoints(tx, pool)
	if err != nil {
		return false, err
	}
	cfg, err := (&VpnGateService{}).vpnGateConfigFrom(tx)
	if err != nil {
		return false, err
	}
	if !cfg.Enabled || !vpnGateWarpFreePresent(tx) {
		desired = nil
	}
	desiredByTag := make(map[string]*model.Endpoint, len(desired))
	for _, endpoint := range desired {
		desiredByTag[endpoint.Tag] = endpoint
	}

	var endpoints []model.Endpoint
	if err := tx.Find(&endpoints).Error; err != nil {
		return false, err
	}
	var outbounds []model.Outbound
	if err := tx.Find(&outbounds).Error; err != nil {
		return false, err
	}
	for _, outbound := range outbounds {
		if desiredByTag[outbound.Tag] != nil {
			return false, common.NewErrorf("tag %s is held by a %s outbound, not a managed VPN Gate node; refusing to overwrite it", outbound.Tag, outbound.Type)
		}
	}
	changed := false
	kept := map[string]bool{}
	for i := range endpoints {
		endpoint := endpoints[i]
		want := desiredByTag[endpoint.Tag]
		if want != nil && !vpnGateUserManagedEndpoint(endpoint) {
			return false, common.NewErrorf("tag %s is held by a %s endpoint, not a managed VPN Gate node; refusing to overwrite it", endpoint.Tag, endpoint.Type)
		}
		if !vpnGateUserManagedEndpoint(endpoint) {
			continue
		}
		if want != nil && endpoint.Type == want.Type &&
			normalizeVpnGateJSON(endpoint.Options) == normalizeVpnGateJSON(want.Options) &&
			normalizeVpnGateJSON(endpoint.Ext) == normalizeVpnGateJSON(want.Ext) {
			kept[endpoint.Tag] = true
			continue
		}
		if err := tx.Delete(&endpoints[i]).Error; err != nil {
			return false, err
		}
		changed = true
	}
	for _, endpoint := range desired {
		if kept[endpoint.Tag] {
			continue
		}
		if err := tx.Create(endpoint).Error; err != nil {
			return false, err
		}
		changed = true
	}
	return changed, nil
}

// GetClientExits lists every client with its current exit. Clients
// without a pin are listed with an empty exit value, so the page needs
// no second call to draw its rows.
func (s *ClientExitService) GetClientExits() (*ClientExits, error) {
	StartVpnGateHealthMonitor()
	db := database.GetDB()
	var clients []model.Client
	if err := db.Model(model.Client{}).Order("id").Find(&clients).Error; err != nil {
		return nil, err
	}
	var mappings []model.ClientExit
	if db.Migrator().HasTable(&model.ClientExit{}) {
		if err := db.Order("client_name").Find(&mappings).Error; err != nil {
			return nil, err
		}
	}
	pinned := make(map[string]model.ClientExit, len(mappings))
	for _, mapping := range mappings {
		pinned[mapping.ClientName] = mapping
	}
	existing, err := exitTags(db)
	if err != nil {
		return nil, err
	}
	poolIDs := map[string]bool{}
	poolCountries := map[string]string{}
	var selectedTags []string
	if db.Migrator().HasTable(&model.VpnGateNode{}) {
		var nodes []model.VpnGateNode
		if err := db.Select("hostname", "ip", "country_short", "selected", "tag").Find(&nodes).Error; err != nil {
			return nil, err
		}
		for _, node := range nodes {
			poolIDs[vpnGateNodeID(node)] = true
			poolCountries[vpnGateNodeID(node)] = node.CountryShort
		}
		for _, node := range selectedVpnGateNodes(nodes) {
			if node.Tag != "" {
				selectedTags = append(selectedTags, node.Tag)
			}
		}
	}
	cfg, err := (&VpnGateService{}).GetVpnGateConfig()
	if err != nil {
		return nil, err
	}
	probeCache := loadVpnGateProbeCache(db)
	now := time.Now()

	result := &ClientExits{
		Exits:      map[string]string{},
		Options:    []string{ExitDirect, FreeNodeTag, ExitVPNGate},
		ExitExists: map[string]bool{},
		Offline:    map[string]bool{},
		Health:     map[string]VpnGateHealth{},
		Current:    map[string]ClientExitCurrent{},
		LastSwitch: lastVpnGateSwitchesByClient(db),
	}
	for _, client := range clients {
		result.Exits[client.Name] = ""
		result.ExitExists[client.Name] = true
		result.Health[client.Name] = VpnGateHealth{State: VpnGateHealthUnknown}
		if mapping, ok := pinned[client.Name]; ok {
			result.Exits[client.Name] = mapping.Exit
			if tag, known := clientExitTargetTag(mapping.Exit); known {
				result.ExitExists[client.Name] = existing[tag]
			} else {
				result.ExitExists[client.Name] = false
			}
			if nodeID, isNode := parseClientExitNode(mapping.Exit); isNode {
				country := mapping.Country
				if poolCountry, inPool := poolCountries[nodeID]; inPool && poolCountry != "" {
					country = poolCountry
				}
				current := ClientExitCurrent{
					NodeID: nodeID, Country: country, Alert: mapping.FailoverAlert,
				}
				if !poolIDs[nodeID] {
					result.Offline[client.Name] = true
					errorText := "pinned node " + nodeID + " is no longer in the pool; exit fails closed"
					if mapping.FailoverAlert != "" {
						errorText = mapping.FailoverAlert
					}
					result.Health[client.Name] = VpnGateHealth{
						State:    VpnGateHealthFailed,
						Category: VpnGateTestError,
						Error:    errorText,
					}
				} else {
					result.Health[client.Name] = vpnGateNodeHealth(nodeID,
						vpnGateUserEndpointTag(nodeID), probeCache, cfg, now)
				}
				current.ExitIP = result.Health[client.Name].ExitIP
				result.Current[client.Name] = current
			} else if mapping.Exit == ExitVPNGate {
				result.Health[client.Name] = vpnGateGroupHealth(selectedTags)
			}
		}
	}
	return result, nil
}

// vpnGateGroupHealth aggregates the selected nodes' health for an
// exit-vpngate pin: ready when any member is ready (that is what the
// group can route through), else connecting when any is connecting,
// else the first member's failure.
func vpnGateGroupHealth(selectedTags []string) VpnGateHealth {
	best := VpnGateHealth{State: VpnGateHealthUnknown}
	for _, tag := range selectedTags {
		health := vpnGateHealthSnapshot(tag)
		switch health.State {
		case VpnGateHealthReady:
			return health
		case VpnGateHealthConnecting:
			best = health
		case VpnGateHealthFailed:
			if best.State == VpnGateHealthUnknown {
				best = health
			}
		}
	}
	return best
}

// SetClientExit pins clientName to exit, or removes the pin when exit is
// "". Accepted exits are direct, warp-free, exit-vpngate and
// vpngate:<hostname>|<ip> naming a node in the current pool; anything
// else is refused and nothing is stored. A node pin must be in the pool
// when chosen -- pinning a node that is not there would only ever fail
// closed -- except re-stating the pin the client already holds, which is
// accepted even after its node left the pool (the rename flow re-sends
// the exit under the new name; the migrated pin must not turn that into
// an error). A pin that later goes offline is kept, offline, until the
// operator chooses another exit or clears it.
//
// The mapping and the per-client endpoint reconciliation commit in one
// transaction, then the core restarts, the order SetInboundExit uses: a
// stopped or maintenance-held core is not an error, and a failed restart
// is reported with the pin left stored.
func (s *ClientExitService) SetClientExit(clientName string, exit string) (*ClientExits, error) {
	clientName = strings.TrimSpace(clientName)
	exit = strings.TrimSpace(exit)
	if clientName == "" {
		return nil, common.NewError("a client name is required")
	}
	// A running batch probe holds temporary endpoints in the core
	// this pin change is about to restart: cancel it first, as a
	// refresh does, so its results are not polluted by the restart.
	cancelVpnGateProbeAndWait(10 * time.Second)
	// Serialise against pool refresh/selection, which materialise the
	// same per-client endpoints from the pins.
	vpnGateRefreshMu.Lock()
	vpnGateRefreshActive.Store(true)
	defer func() {
		vpnGateRefreshActive.Store(false)
		vpnGateRefreshMu.Unlock()
	}()

	db := database.GetDB()
	var count int64
	if err := db.Model(model.Client{}).Where("name = ?", clientName).Count(&count).Error; err != nil {
		return nil, err
	}
	if count == 0 {
		return nil, common.NewErrorf("client [%s] does not exist", clientName)
	}
	// country is recorded with a node pin so same-country failover
	// can still choose a replacement after the node leaves the pool.
	country := ""
	if exit != "" {
		switch exit {
		case ExitDirect, FreeNodeTag, ExitVPNGate:
		default:
			nodeID, isNode := parseClientExitNode(exit)
			if !isNode {
				return nil, common.NewErrorf("exit [%s] is not direct, %s, %s or %s<hostname>|<ip>", exit, FreeNodeTag, ExitVPNGate, ClientExitNodePrefix)
			}
			exit = ClientExitNodePrefix + nodeID
			var stored model.ClientExit
			err := db.Where("client_name = ?", clientName).Limit(1).Find(&stored).Error
			if err != nil {
				return nil, err
			}
			country = stored.Country
			if stored.Exit != exit {
				var nodes []model.VpnGateNode
				if db.Migrator().HasTable(&model.VpnGateNode{}) {
					if err := db.Select("hostname", "ip", "country_short").Find(&nodes).Error; err != nil {
						return nil, err
					}
				}
				inPool := false
				for _, node := range nodes {
					if vpnGateNodeID(node) == nodeID {
						inPool = true
						country = node.CountryShort
						break
					}
				}
				if !inPool {
					return nil, common.NewErrorf("node [%s] is not in the current pool; refresh the pool and pick from it", nodeID)
				}
			}
		}
	}

	err := db.Transaction(func(tx *gorm.DB) error {
		if exit == "" {
			if err := tx.Where("client_name = ?", clientName).Delete(model.ClientExit{}).Error; err != nil {
				return err
			}
		} else {
			// The operator just chose: record the node's country for
			// same-country failover and clear any dead-pin alert.
			mapping := model.ClientExit{
				ClientName: clientName, Exit: exit, Country: country,
				UpdatedAt: time.Now().Unix(),
			}
			var stored model.ClientExit
			err := tx.Where("client_name = ?", clientName).First(&stored).Error
			if err == gorm.ErrRecordNotFound {
				if err := tx.Create(&mapping).Error; err != nil {
					return err
				}
			} else if err != nil {
				return err
			} else if err := tx.Model(model.ClientExit{}).Where("id = ?", stored.Id).
				Updates(map[string]any{
					"exit": exit, "country": country, "failover_alert": "",
					"updated_at": mapping.UpdatedAt,
				}).Error; err != nil {
				return err
			}
		}
		_, err := syncClientVpnGateEndpoints(tx)
		return err
	})
	if err != nil {
		return nil, err
	}
	MarkUpdated()

	if s.inMaintenance() || corePtr == nil || !corePtr.IsRunning() {
		return s.GetClientExits()
	}
	vpnGateRestartGeneration.Add(1)
	vpnGateRestarting.Store(true)
	restartErr := s.RestartCore()
	vpnGateRestarting.Store(false)
	if err := restartErr; err != nil {
		logger.Warning("client exit: restart after pinning ", clientName, " to ", exit, ": ", err)
		exits, exitsErr := s.GetClientExits()
		if exitsErr != nil {
			return nil, err
		}
		return exits, common.NewErrorf("exit stored but core restart failed: %v", err)
	}
	prewarmVpnGateHealth()
	return s.GetClientExits()
}

// clientExitRule is a generated route rule selecting one client by
// auth_user -- the kernel field is option/rule.go RawDefaultRule.AuthUser,
// json "auth_user", a list of user names; action/outbound as in
// inboundExitRule.
type clientExitRule struct {
	AuthUser []string `json:"auth_user"`
	Action   string   `json:"action"`
	Outbound string   `json:"outbound,omitempty"`
}

// clientExitRules builds one generated rule per pin, in client-name
// order. A pin whose exit object is not among the config's
// outbounds/endpoints -- including a referenced node whose endpoint
// refresh removed when the node left the pool -- becomes a reject rule:
// fail closed, never the inbound pin or the default route.
func clientExitRules(db *gorm.DB, exitTagSet map[string]bool) ([]json.RawMessage, error) {
	if !db.Migrator().HasTable(&model.ClientExit{}) {
		return nil, nil
	}
	var mappings []model.ClientExit
	if err := db.Order("client_name").Find(&mappings).Error; err != nil {
		return nil, err
	}
	var generated []json.RawMessage
	for _, mapping := range mappings {
		rule := clientExitRule{AuthUser: []string{mapping.ClientName}, Action: "reject"}
		if tag, known := clientExitTargetTag(mapping.Exit); known && exitTagSet[tag] {
			rule.Action = "route"
			rule.Outbound = tag
		}
		encoded, err := json.Marshal(rule)
		if err != nil {
			return nil, err
		}
		generated = append(generated, encoded)
	}
	return generated, nil
}

// --- keeping pins in step with client saves ---------------------------------
//
// ClientService.Save calls these inside its transaction, so a rename
// carries the pin to the new name (the frontend only ever sends
// setClientExit for the new name, and re-stating the same exit there is
// accepted), a deletion drops it, and a creation clears any orphaned pin
// left under that name from before the hook existed -- a name reused by
// a different employee must not inherit the previous one's exit.

func syncClientExitOnRename(tx *gorm.DB, oldName, newName string) error {
	if newName == "" || oldName == newName ||
		!tx.Migrator().HasTable(&model.ClientExit{}) {
		return nil
	}
	if oldName == "" {
		// No stored client stood behind this save, so it created one:
		// clear an orphaned pin under the name, as a creation does.
		hadNodePin, err := deleteClientExits(tx, []string{newName})
		if err == nil && hadNodePin {
			_, err = syncClientVpnGateEndpoints(tx)
		}
		return err
	}
	var pinned int64
	if err := tx.Model(model.ClientExit{}).Where("client_name = ?", oldName).Count(&pinned).Error; err != nil {
		return err
	}
	if pinned == 0 {
		// Nothing follows the rename; an orphan under the new name would
		// now take effect on this client, so clear it like a creation.
		hadNodePin, err := deleteClientExits(tx, []string{newName})
		if err == nil && hadNodePin {
			_, err = syncClientVpnGateEndpoints(tx)
		}
		return err
	}
	// The renamed pin wins over an orphaned one under the new name.
	if err := tx.Where("client_name = ?", newName).Delete(model.ClientExit{}).Error; err != nil {
		return err
	}
	return tx.Model(model.ClientExit{}).Where("client_name = ?", oldName).
		Updates(map[string]any{"client_name": newName, "updated_at": time.Now().Unix()}).Error
}

// deleteClientExits drops the pins of the named clients and reports
// whether any of them referenced a pool node, so the caller can
// reconcile the per-client endpoints (an orphaned endpoint would keep
// its OpenVPN connection up for nobody).
func deleteClientExits(tx *gorm.DB, names []string) (bool, error) {
	if len(names) == 0 || !tx.Migrator().HasTable(&model.ClientExit{}) {
		return false, nil
	}
	var mappings []model.ClientExit
	if err := tx.Where("client_name in ?", names).Find(&mappings).Error; err != nil {
		return false, err
	}
	hadNodePin := false
	for _, mapping := range mappings {
		if _, ok := parseClientExitNode(mapping.Exit); ok {
			hadNodePin = true
		}
	}
	if err := tx.Where("client_name in ?", names).Delete(model.ClientExit{}).Error; err != nil {
		return false, err
	}
	// The failover history goes with the pin: a name reused by a
	// different employee must not inherit the previous one's switches.
	if tx.Migrator().HasTable(&model.VpnGateExitSwitch{}) {
		if err := tx.Where("scope = ? AND client_name in ?", "client", names).
			Delete(model.VpnGateExitSwitch{}).Error; err != nil {
			return false, err
		}
	}
	return hadNodePin, nil
}

// clientExitNamesBeforeSave reads, ahead of a client save, the names the
// pin table knows the affected clients by, and whether the save changes
// which auth_user a pin selects (a rename or deletion of a pinned
// client). ConfigService.Save uses the second answer to restart the core:
// client saves normally only push new users into the running core, which
// would leave the generated auth_user rule naming the old name -- the
// renamed client's traffic would fall through to the inbound pin or the
// default route until the next restart.
func clientExitNamesBeforeSave(tx *gorm.DB, act string, data json.RawMessage) (map[uint]string, bool, error) {
	names := map[uint]string{}
	if !tx.Migrator().HasTable(&model.ClientExit{}) {
		return names, false, nil
	}
	type named struct {
		Id   uint   `json:"id"`
		Name string `json:"name"`
	}
	var incoming []named
	switch act {
	case "edit":
		var one named
		if err := json.Unmarshal(data, &one); err != nil {
			return names, false, err
		}
		incoming = []named{one}
	case "editbulk":
		if err := json.Unmarshal(data, &incoming); err != nil {
			return names, false, err
		}
	case "del":
		var id uint
		if err := json.Unmarshal(data, &id); err != nil {
			return names, false, err
		}
		incoming = []named{{Id: id}}
	case "delbulk":
		var ids []uint
		if err := json.Unmarshal(data, &ids); err != nil {
			return names, false, err
		}
		for _, id := range ids {
			incoming = append(incoming, named{Id: id})
		}
	default:
		return names, false, nil
	}
	restart := false
	for _, in := range incoming {
		if in.Id == 0 {
			continue
		}
		var old model.Client
		err := tx.Model(model.Client{}).Select("name").Where("id = ?", in.Id).First(&old).Error
		if err == gorm.ErrRecordNotFound {
			continue
		}
		if err != nil {
			return names, false, err
		}
		names[in.Id] = old.Name
		renamed := (act == "edit" || act == "editbulk") &&
			strings.TrimSpace(in.Name) != "" && strings.TrimSpace(in.Name) != old.Name
		if act == "del" || act == "delbulk" || renamed {
			var pinned int64
			if err := tx.Model(model.ClientExit{}).Where("client_name = ?", old.Name).Count(&pinned).Error; err != nil {
				return names, false, err
			}
			if pinned > 0 {
				restart = true
			}
		}
	}
	return names, restart, nil
}
