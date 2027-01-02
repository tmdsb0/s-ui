package service

// Same-country automatic failover for pinned VPN Gate exits.
//
// A per-client pin (vpngate:<hostname>|<ip>) and the manual
// exit-vpngate selection used to fail closed forever when their node
// died or left the pool: the employee's exit IP was stable, but a dead
// volunteer server meant no exit at all until the operator noticed
// and re-picked. Now, when the health monitor judges the pinned node
// dead -- two consecutive failed observations, or terminally failed
// again after a rebuild, so one transient AUTH_FAILED from a full
// server does not move anyone -- the pin moves to the lowest-latency
// node of the same country that the batch probe cache measured usable
// (category ok), materialises it, reloads routing (core restart, the
// same path a manual re-pin takes), and records the switch. The
// original node recovering never switches back: the exit IP moves at
// most once per death, and the history says when and why.
//
// The boundaries are the point: never another country (the employee's
// shops are registered to one country's exit), never direct (that
// would leak the panel host), never a node another pin already uses
// (each employee keeps a distinct exit IP). With no usable
// same-country candidate, or auto_failover off, the pin stays where
// it is, fails closed, and carries an alert saying so. The auto
// urltest group is untouched: it already routes around dead members.

import (
	"sort"
	"strings"
	"time"

	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
	"github.com/alireza0/s-ui/logger"

	"gorm.io/gorm"
)

// VpnGateSwitchInfo is one recorded failover as the API reports it:
// from/to are stable node ids, at is RFC3339.
type VpnGateSwitchInfo struct {
	From   string `json:"from"`
	To     string `json:"to"`
	At     string `json:"at"`
	Reason string `json:"reason"`
}

func switchInfo(row model.VpnGateExitSwitch) *VpnGateSwitchInfo {
	return &VpnGateSwitchInfo{
		From:   row.FromNodeID,
		To:     row.ToNodeID,
		At:     time.Unix(row.CreatedAt, 0).UTC().Format(time.RFC3339),
		Reason: row.Reason,
	}
}

// lastVpnGateSwitch reads the newest switch for a scope ("manual", or
// "client" with a client name), nil when none ever happened or the
// history table does not exist yet.
func lastVpnGateSwitch(db *gorm.DB, scope, clientName string) *VpnGateSwitchInfo {
	if db == nil || !db.Migrator().HasTable(&model.VpnGateExitSwitch{}) {
		return nil
	}
	query := db.Where("scope = ?", scope)
	if scope == "client" {
		query = query.Where("client_name = ?", clientName)
	}
	var row model.VpnGateExitSwitch
	if err := query.Order("id desc").Limit(1).Find(&row).Error; err != nil || row.Id == 0 {
		return nil
	}
	return switchInfo(row)
}

func lastVpnGateSwitchesByClient(db *gorm.DB) map[string]*VpnGateSwitchInfo {
	switches := map[string]*VpnGateSwitchInfo{}
	if db == nil || !db.Migrator().HasTable(&model.VpnGateExitSwitch{}) {
		return switches
	}
	var rows []model.VpnGateExitSwitch
	if err := db.Where("scope = ?", "client").Order("id").Find(&rows).Error; err != nil {
		return switches
	}
	for _, row := range rows {
		switches[row.ClientName] = switchInfo(row) // newest wins
	}
	return switches
}

// --- alerts ------------------------------------------------------------------

// setVpnGateSelectionAlert records (or clears, with "") why the manual
// pick is dead but unreplaced. Change-only, so the monitor can call
// it every tick without rewriting the setting.
func setVpnGateSelectionAlert(alert string) {
	db := database.GetDB()
	if db == nil {
		return
	}
	if current, ok, err := vpnGateSetting(db, settingVpnGateSelectionAlert); err == nil && ok && current == alert {
		return
	}
	if err := db.Transaction(func(tx *gorm.DB) error {
		return setVpnGateSetting(tx, settingVpnGateSelectionAlert, alert)
	}); err != nil {
		logger.Warning("vpngate failover: record selection alert: ", err)
	}
}

func setClientFailoverAlert(clientName, alert string) {
	db := database.GetDB()
	if db == nil || !db.Migrator().HasTable(&model.ClientExit{}) {
		return
	}
	var mapping model.ClientExit
	if err := db.Where("client_name = ?", clientName).Limit(1).Find(&mapping).Error; err != nil ||
		mapping.ClientName == "" || mapping.FailoverAlert == alert {
		return
	}
	if err := db.Model(model.ClientExit{}).Where("id = ?", mapping.Id).
		Update("failover_alert", alert).Error; err != nil {
		logger.Warning("vpngate failover: record alert for ", clientName, ": ", err)
	}
}

// clearVpnGateAlertsForTag clears failover alerts on the pins using a
// tag whose node just probed usable again: the exit works, the red
// state must not outlive the failure. It never switches anything
// back -- a pin that already moved stays on its new node.
func clearVpnGateAlertsForTag(tag string) {
	db := database.GetDB()
	if db == nil {
		return
	}
	clients, manual, _ := vpnGateFailoverScopes(db, tag)
	for _, client := range clients {
		setClientFailoverAlert(client, "")
	}
	if manual {
		setVpnGateSelectionAlert("")
	}
}

// vpnGateFailoverScopes resolves a materialised tag to the pinned
// exits behind it: the clients pinning its node (per-client endpoint)
// and/or the manual selection (group endpoint in manual mode). An
// auto-group member resolves to nothing -- urltest already routes
// around it, and there is no pin to move.
func vpnGateFailoverScopes(db *gorm.DB, tag string) (clients []string, manual bool, nodeID string) {
	var endpoint model.Endpoint
	if err := db.Where("tag = ?", tag).Limit(1).Find(&endpoint).Error; err != nil || endpoint.Tag != tag {
		return nil, false, ""
	}
	if vpnGateUserManagedEndpoint(endpoint) {
		nodeID, _, _ = vpnGateNodeForTag(db, tag)
		if nodeID == "" {
			return nil, false, ""
		}
		if db.Migrator().HasTable(&model.ClientExit{}) {
			var mappings []model.ClientExit
			if err := db.Where("exit = ?", ClientExitNodePrefix+nodeID).
				Order("client_name").Find(&mappings).Error; err == nil {
				for _, mapping := range mappings {
					clients = append(clients, mapping.ClientName)
				}
			}
		}
		return clients, false, nodeID
	}
	if vpnGateManagedEndpoint(endpoint) {
		// A group tag (vpngate-<cc>-<n>) is also how a per-client
		// pinned node shows in the pool when it ranks into the
		// auto group: the pin behind it must resolve here, or its
		// connecting deadline promises a switch nobody attempts.
		var nodes []model.VpnGateNode
		hasNodes := db.Migrator().HasTable(&model.VpnGateNode{})
		if hasNodes &&
			db.Select("hostname", "ip", "tag").Find(&nodes).Error == nil {
			for _, node := range nodes {
				if node.Tag != tag {
					continue
				}
				nodeID = vpnGateNodeID(node)
				hasExits := db.Migrator().HasTable(&model.ClientExit{})
				if hasExits {
					var mappings []model.ClientExit
					err := db.Where("exit = ?", ClientExitNodePrefix+nodeID).
						Order("client_name").Find(&mappings).Error
					if err == nil {
						for _, mapping := range mappings {
							clients = append(clients, mapping.ClientName)
						}
					}
				}
				if sel, err := getVpnGateSelection(db); err == nil &&
					sel.Manual && sel.NodeID == nodeID {
					manual = true
				}
				return clients, manual, nodeID
			}
		}
	}
	return nil, false, ""
}

// --- death judgement and the attempt -----------------------------------------

const (
	// vpnGateDeathFailures is the consecutive-failure count that
	// judges a pinned node dead. Assigned exits are probed every
	// monitor tick (10s), so two consecutive failures -- never one,
	// a single probe can lose to network jitter -- judge death in
	// about twenty seconds instead of minutes.
	vpnGateDeathFailures = 2
	// vpnGateFailoverCooldown spaces attempts for a node that stays
	// dead: a candidate (or a warmed standby) may appear meanwhile,
	// and the alert must not be rewritten every tick.
	vpnGateFailoverCooldown = 15 * time.Second
	// vpnGateFailoverMinInterval is the shortest gap between two
	// switches of the same pin, so a run of dead volunteer servers
	// cannot chain-switch an employee through the pool every few
	// seconds. It matches the standby connecting judgement: a node
	// switched to gets that long to come up before it can be
	// replaced again.
	vpnGateFailoverMinInterval = vpnGateConnectingTimeoutStandby
)

// vpnGateSwitchTooSoon reports whether this pin already switched
// inside the minimum interval (from the recorded history, so it
// survives a panel restart).
func vpnGateSwitchTooSoon(db *gorm.DB, scope, clientName string) bool {
	last := lastVpnGateSwitch(db, scope, clientName)
	if last == nil {
		return false
	}
	at, err := time.Parse(time.RFC3339, last.At)
	return err == nil && time.Since(at) < vpnGateFailoverMinInterval
}

// noCandidateAlert is the fail-closed alert when no usable
// same-country node exists; a connecting timeout names itself so
// the operator sees the exit timed out, not a generic failure.
func noCandidateAlert(country, reason, exitName string) string {
	if strings.Contains(reason, "connecting timeout") {
		return "连接超时且无可用同国节点（" + strings.ToUpper(country) +
			"）；" + exitName + " fails closed"
	}
	return "no usable same-country (" + strings.ToUpper(country) +
		") node in the probe cache; " + reason + "; " + exitName + " fails closed"
}

func vpnGateTagDead(tag string) bool {
	vpnGateHealthMu.Lock()
	defer vpnGateHealthMu.Unlock()
	entry := vpnGateHealthByTag[tag]
	return entry != nil &&
		(entry.consecFailures >= vpnGateDeathFailures || entry.terminalAfterRebuild ||
			entry.connectingDead)
}

// vpnGateDeadReason names why a tag is judged dead, for the switch
// record and alerts; a connecting timeout keeps its identity
// through the sweep paths, not just the monitor tick.
func vpnGateDeadReason(tag string) string {
	vpnGateHealthMu.Lock()
	entry := vpnGateHealthByTag[tag]
	connectingDead := entry != nil && entry.connectingDead
	vpnGateHealthMu.Unlock()
	if connectingDead {
		return "connecting timeout: tunnel never came up within " +
			vpnGateConnectingTimeoutFor(tag).String()
	}
	if reason := vpnGateHealthSnapshot(tag).Error; reason != "" {
		return reason
	}
	return "health monitor failure threshold reached"
}

// vpnGateAttemptFailover moves every pin behind a dead tag to a usable
// same-country node. It reports true only when every pin moved (the
// caller then skips rebuilding the dead endpoint); a partial move
// leaves the remaining pin failing closed with its alert, and the
// rebuild may still revive the node for it. Not dead, no pin behind
// the tag, cooldown, or a refresh in progress all report false and
// change nothing.
func vpnGateAttemptFailover(tag, reason string) bool {
	if !vpnGateTagDead(tag) {
		return false
	}
	if vpnGateProbeRunning() {
		// Switching restarts the core, which would kill the batch
		// probe's temporary endpoints and record their deaths as
		// node failures -- so cancel the batch (a cancelled run
		// writes no failure cache) and switch now. Waiting for
		// the batch to finish left a dead pinned exit unswitched
		// for as long as probing ran, past its deadline.
		cancelVpnGateProbeAndWait(10 * time.Second)
	}
	if !vpnGateRefreshMu.TryLock() {
		return false // refresh/selection in progress; next tick retries
	}
	vpnGateRefreshActive.Store(true)
	defer func() {
		vpnGateRefreshActive.Store(false)
		vpnGateRefreshMu.Unlock()
	}()
	return vpnGateAttemptFailoverLocked(tag, reason, true)
}

// vpnGateAttemptFailoverLocked is vpnGateAttemptFailover with
// vpnGateRefreshMu already held (the refresh path). restart=false
// defers the core restart to the caller, which may move several pins
// and restart once for all of them.
func vpnGateAttemptFailoverLocked(tag, reason string, restart bool) bool {
	db := database.GetDB()
	if db == nil {
		return false
	}
	clients, manual, nodeID := vpnGateFailoverScopes(db, tag)
	if len(clients) == 0 && !manual {
		return false
	}
	entry := vpnGateHealthEntryFor(tag)
	now := time.Now()
	vpnGateHealthMu.Lock()
	if now.Before(entry.nextFailoverAttempt) {
		vpnGateHealthMu.Unlock()
		return false
	}
	entry.nextFailoverAttempt = now.Add(vpnGateFailoverCooldown)
	vpnGateHealthMu.Unlock()

	cfg, err := (&VpnGateService{}).GetVpnGateConfig()
	if err != nil {
		logger.Warning("vpngate failover: read config: ", err)
		return false
	}
	if !cfg.Enabled {
		return false // pool off: exits are torn down on purpose
	}
	deadReason := "pinned node " + nodeID + " judged dead: " + reason
	if !cfg.AutoFailover {
		alert := "auto_failover is off; " + deadReason + "; exit fails closed"
		for _, client := range clients {
			setClientFailoverAlert(client, alert)
		}
		if manual {
			setVpnGateSelectionAlert(alert)
		}
		return false
	}

	setEntryFailoverError := func(msg string) {
		vpnGateHealthMu.Lock()
		entry.failoverError = msg
		vpnGateHealthMu.Unlock()
	}
	switched, remaining := 0, 0
	for _, client := range clients {
		if ok, err := switchClientVpnGateNodeLocked(client, deadReason); ok {
			switched++
		} else {
			remaining++
			if err != nil {
				logger.Warning("vpngate failover: switch ", client, ": ", err)
				setClientFailoverAlert(client,
					"same-country failover failed: "+err.Error()+"; exit fails closed")
			}
		}
	}
	if manual {
		if ok, err := switchManualVpnGateNodeLocked(deadReason); ok {
			switched++
		} else {
			remaining++
			if err != nil {
				logger.Warning("vpngate failover: switch manual selection: ", err)
				setVpnGateSelectionAlert(
					"same-country failover failed: " + err.Error() + "; exit-vpngate fails closed")
			}
		}
	}
	if remaining > 0 {
		// The per-pin alert carries the detail; the health row
		// shows why it is still waiting and that retries continue
		// on the cooldown instead of an indefinite wait.
		setEntryFailoverError("自动换同国节点未成功，正在重试（见出口告警）")
	} else if switched > 0 {
		setEntryFailoverError("")
	}
	if switched > 0 && restart {
		if err := restartAfterVpnGateFailover(); err != nil {
			setEntryFailoverError("已换同国节点但核心重启失败，正在重试: " + err.Error())
			logger.Warning("vpngate failover: core restart after switch: ", err)
			alert := "switched to a same-country node but core restart failed: " + err.Error()
			for _, client := range clients {
				setClientFailoverAlert(client, alert)
			}
			if manual {
				setVpnGateSelectionAlert(alert)
			}
		}
	}
	return switched > 0 && remaining == 0
}

// vpnGateFailoverSweep attempts failover for every materialised tag
// currently judged dead. The batch probe calls it when a run finishes:
// fresh cache may hold the replacement a dead pin was waiting for.
func vpnGateFailoverSweep() {
	for _, tag := range vpnGateMaterialisedTags() {
		if vpnGateTagDead(tag) {
			reason := vpnGateDeadReason(tag)
			vpnGateAttemptFailover(tag, reason)
		}
	}
}

// vpnGateFailoverSweepLocked is the sweep with vpnGateRefreshMu held
// (end of a refresh, after offline pins were handled). It reports
// whether anything moved, and defers the restart to the caller.
func vpnGateFailoverSweepLocked() bool {
	moved := false
	for _, tag := range vpnGateMaterialisedTags() {
		if vpnGateTagDead(tag) {
			reason := vpnGateDeadReason(tag)
			if vpnGateAttemptFailoverLocked(tag, reason, false) {
				moved = true
			}
		}
	}
	return moved
}

// --- candidate choice ----------------------------------------------------------

// pickVpnGateFailoverCandidate chooses the replacement: same country,
// in the current pool, probe cache category ok, lowest latency first
// (a stale ok only when no fresh ok exists), never the dead node,
// never a node in exclude (other pins' nodes -- each employee keeps a
// distinct exit IP), and never a materialised node currently measured
// failed. No candidate is a normal outcome, not an error: the pin
// fails closed with its alert.
func pickVpnGateFailoverCandidate(db *gorm.DB, country, fromNodeID string, exclude map[string]bool, cfg *VpnGateConfig, now time.Time) (model.VpnGateNode, bool) {
	return pickVpnGateFailoverCandidateMode(db, country, fromNodeID, exclude, cfg, now, true)
}

// pickVpnGateFailoverCandidateMode is pickVpnGateFailoverCandidate
// with the standby preference switchable: warming a standby must
// not pick the standby itself.
func pickVpnGateFailoverCandidateMode(db *gorm.DB, country, fromNodeID string, exclude map[string]bool, cfg *VpnGateConfig, now time.Time, preferStandby bool) (model.VpnGateNode, bool) {
	var nodes []model.VpnGateNode
	if err := db.Find(&nodes).Error; err != nil {
		return model.VpnGateNode{}, false
	}
	if preferStandby {
		// The warmed standby was measured usable seconds ago
		// through a live tunnel; it beats any cache reading.
		if standbyID, ok := vpnGateStandbyNode(country); ok &&
			standbyID != fromNodeID && !exclude[standbyID] {
			for _, node := range nodes {
				if vpnGateNodeID(node) == standbyID &&
					strings.EqualFold(node.CountryShort, country) {
					return node, true
				}
			}
		}
	}
	cache := loadVpnGateProbeCache(db)
	var endpoints []model.Endpoint
	_ = db.Find(&endpoints)
	materialised := vpnGateMaterialisedNodeTags(nodes, endpoints)

	type candidate struct {
		node    model.VpnGateNode
		stale   bool
		latency int
	}
	var candidates []candidate
	for _, node := range nodes {
		id := vpnGateNodeID(node)
		if !strings.EqualFold(node.CountryShort, country) || id == fromNodeID || exclude[id] {
			continue
		}
		row, ok := cache[id]
		if !ok || row.Category != VpnGateTestOK {
			continue
		}
		if tag := materialised[id]; tag != "" && vpnGateTagDead(tag) {
			continue
		}
		if tag := materialised[id]; tag != "" {
			if health := vpnGateHealthSnapshot(tag); health.State == VpnGateHealthFailed {
				continue
			}
		}
		latency := row.LatencyMs
		if latency <= 0 {
			latency = 1 << 30
		}
		candidates = append(candidates, candidate{
			node:    node,
			stale:   vpnGateProbeHealth(row, cfg, now).Stale,
			latency: latency,
		})
	}
	if len(candidates) == 0 {
		return model.VpnGateNode{}, false
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].stale != candidates[j].stale {
			return !candidates[i].stale
		}
		if candidates[i].latency != candidates[j].latency {
			return candidates[i].latency < candidates[j].latency
		}
		return vpnGateNodeID(candidates[i].node) < vpnGateNodeID(candidates[j].node)
	})
	return candidates[0].node, true
}

// vpnGatePinnedNodeIDs lists node ids other pins already use: every
// per-client pin except exceptClient's, plus the manual selection
// unless exceptManual. A failover target must not share an exit IP
// with another employee or the manual exit.
func vpnGatePinnedNodeIDs(db *gorm.DB, exceptClient string, exceptManual bool) map[string]bool {
	exclude := map[string]bool{}
	if db.Migrator().HasTable(&model.ClientExit{}) {
		var mappings []model.ClientExit
		if err := db.Find(&mappings).Error; err == nil {
			for _, mapping := range mappings {
				if mapping.ClientName == exceptClient {
					continue
				}
				if nodeID, ok := parseClientExitNode(mapping.Exit); ok {
					exclude[nodeID] = true
				}
			}
		}
	}
	if !exceptManual {
		if sel, err := getVpnGateSelection(db); err == nil && sel.Manual {
			exclude[sel.NodeID] = true
		}
	}
	return exclude
}

// --- the switches --------------------------------------------------------------

// switchClientVpnGateNodeLocked moves one client's pin to the best
// usable same-country node, materialises its endpoint and records
// the switch, in one transaction. The caller holds vpnGateRefreshMu
// and restarts the core once for however many pins moved. No
// candidate (or no recorded country) leaves the pin untouched,
// failing closed, with the alert set.
func switchClientVpnGateNodeLocked(clientName, reason string) (bool, error) {
	db := database.GetDB()
	var mapping model.ClientExit
	if err := db.Where("client_name = ?", clientName).Limit(1).Find(&mapping).Error; err != nil {
		return false, err
	}
	fromNodeID, isNode := parseClientExitNode(mapping.Exit)
	if mapping.ClientName == "" || !isNode {
		return false, nil
	}
	cfg, err := (&VpnGateService{}).GetVpnGateConfig()
	if err != nil {
		return false, err
	}
	country := mapping.Country
	if country == "" {
		// Pins from before the country was recorded: take it from
		// the pool row while the node is still listed.
		var nodes []model.VpnGateNode
		if db.Migrator().HasTable(&model.VpnGateNode{}) &&
			db.Select("hostname", "ip", "country_short").Find(&nodes).Error == nil {
			for _, node := range nodes {
				if vpnGateNodeID(node) == fromNodeID {
					country = node.CountryShort
					break
				}
			}
		}
	}
	if country == "" {
		setClientFailoverAlert(clientName,
			"pinned node "+fromNodeID+" is dead but its country was never recorded; exit fails closed -- re-pin the client to a node")
		return false, nil
	}
	if vpnGateSwitchTooSoon(db, "client", clientName) {
		setClientFailoverAlert(clientName,
			"刚切换到新节点，等待其连接（防连环切换）；exit fails closed until the grace period ends")
		return false, nil
	}
	candidate, ok := pickVpnGateFailoverCandidate(db, country, fromNodeID,
		vpnGatePinnedNodeIDs(db, clientName, false), cfg, time.Now())
	if !ok {
		setClientFailoverAlert(clientName, noCandidateAlert(country, reason, "exit"))
		return false, nil
	}
	toNodeID := vpnGateNodeID(candidate)
	err = db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(model.ClientExit{}).Where("id = ?", mapping.Id).Updates(map[string]any{
			"exit":           ClientExitNodePrefix + toNodeID,
			"country":        candidate.CountryShort,
			"failover_alert": "",
			"updated_at":     time.Now().Unix(),
		}).Error; err != nil {
			return err
		}
		if _, err := syncClientVpnGateEndpoints(tx); err != nil {
			return err
		}
		return tx.Create(&model.VpnGateExitSwitch{
			Scope: "client", ClientName: clientName,
			FromNodeID: fromNodeID, ToNodeID: toNodeID,
			Country: candidate.CountryShort, Reason: reason,
			CreatedAt: time.Now().Unix(),
		}).Error
	})
	if err != nil {
		return false, err
	}
	vpnGateStandbyConsumed(toNodeID)
	resetVpnGateHealthForSwitch(vpnGateUserEndpointTag(toNodeID))
	MarkUpdated()
	logger.Info("vpngate failover: client ", clientName, " ", fromNodeID, " -> ", toNodeID,
		" (", candidate.CountryShort, "): ", reason)
	return true, nil
}

// switchManualVpnGateNodeLocked is the manual selection's version:
// the pick moves to the best usable same-country node and the group
// re-materialises around it. Caller holds vpnGateRefreshMu and
// restarts the core.
func switchManualVpnGateNodeLocked(reason string) (bool, error) {
	db := database.GetDB()
	sel, err := getVpnGateSelection(db)
	if err != nil {
		return false, err
	}
	if !sel.Manual {
		return false, nil
	}
	cfg, err := (&VpnGateService{}).GetVpnGateConfig()
	if err != nil {
		return false, err
	}
	country := sel.Country
	if country == "" {
		setVpnGateSelectionAlert("manual selection " + sel.NodeID +
			" is dead but its country was never recorded; exit-vpngate fails closed -- pick another node or return to auto")
		return false, nil
	}
	if vpnGateSwitchTooSoon(db, "manual", "") {
		setVpnGateSelectionAlert(
			"刚切换到新节点，等待其连接（防连环切换）；exit-vpngate fails closed until the grace period ends")
		return false, nil
	}
	candidate, ok := pickVpnGateFailoverCandidate(db, country, sel.NodeID,
		vpnGatePinnedNodeIDs(db, "", true), cfg, time.Now())
	if !ok {
		setVpnGateSelectionAlert(noCandidateAlert(country, reason, "exit-vpngate"))
		return false, nil
	}
	var nodes []model.VpnGateNode
	if err := db.Find(&nodes).Error; err != nil {
		return false, err
	}
	fromNodeID := sel.NodeID
	toNodeID := vpnGateNodeID(candidate)
	newSel := &vpnGateSelection{
		Manual: true, NodeID: toNodeID,
		IP: candidate.IP, Country: candidate.CountryShort,
	}
	applyVpnGateSelectionMode(nodes, cfg, newSel)
	if _, err := (&VpnGateService{}).storeVpnGatePool(nodes, cfg, newSel, false); err != nil {
		return false, err
	}
	if err := db.Create(&model.VpnGateExitSwitch{
		Scope:      "manual",
		FromNodeID: fromNodeID, ToNodeID: toNodeID,
		Country: candidate.CountryShort, Reason: reason,
		CreatedAt: time.Now().Unix(),
	}).Error; err != nil {
		logger.Warning("vpngate failover: record manual switch: ", err)
	}
	setVpnGateSelectionAlert("")
	vpnGateStandbyConsumed(toNodeID)
	// The manual tag (vpngate-<cc>-1) is reused for the new node:
	// clear the dead node's health/death state behind it and arm
	// the new node's connecting grace.
	for _, node := range nodes {
		if node.Selected && node.Tag != "" {
			resetVpnGateHealthForSwitch(node.Tag)
		}
	}
	MarkUpdated()
	logger.Info("vpngate failover: manual selection ", fromNodeID, " -> ", toNodeID,
		" (", candidate.CountryShort, "): ", reason)
	return true, nil
}

// failoverOfflineVpnGatePinsLocked handles pins whose node is no
// longer in the pool after a refresh: the node is gone, which is as
// dead as it gets, so the same same-country replacement applies.
// With auto_failover off (or no candidate) the pins stay offline and
// fail closed, with the alert recorded. Caller holds
// vpnGateRefreshMu; the core restarts once if anything moved.
func failoverOfflineVpnGatePinsLocked(cfg *VpnGateConfig) {
	db := database.GetDB()
	if db == nil || !cfg.Enabled {
		return
	}
	poolIDs := map[string]bool{}
	var nodes []model.VpnGateNode
	if db.Migrator().HasTable(&model.VpnGateNode{}) &&
		db.Select("hostname", "ip").Find(&nodes).Error == nil {
		for _, node := range nodes {
			poolIDs[vpnGateNodeID(node)] = true
		}
	}
	switched := 0
	if db.Migrator().HasTable(&model.ClientExit{}) {
		var mappings []model.ClientExit
		if err := db.Order("client_name").Find(&mappings).Error; err == nil {
			for _, mapping := range mappings {
				nodeID, isNode := parseClientExitNode(mapping.Exit)
				if !isNode || poolIDs[nodeID] {
					continue
				}
				reason := "pinned node " + nodeID + " left the pool"
				if !cfg.AutoFailover {
					setClientFailoverAlert(mapping.ClientName,
						"auto_failover is off; "+reason+"; exit fails closed")
					continue
				}
				if ok, err := switchClientVpnGateNodeLocked(mapping.ClientName, reason); ok {
					switched++
				} else if err != nil {
					logger.Warning("vpngate failover: offline switch ", mapping.ClientName, ": ", err)
				}
			}
		}
	}
	if sel, err := getVpnGateSelection(db); err == nil && sel.Manual && !poolIDs[sel.NodeID] {
		reason := "manual selection " + sel.NodeID + " left the pool"
		if !cfg.AutoFailover {
			setVpnGateSelectionAlert("auto_failover is off; " + reason + "; exit-vpngate fails closed")
		} else if ok, err := switchManualVpnGateNodeLocked(reason); ok {
			switched++
		} else if err != nil {
			logger.Warning("vpngate failover: offline manual switch: ", err)
		}
	}
	// Pins still in the pool but already judged dead get their attempt
	// too: the refresh may have brought the candidate (or the operator
	// just turned auto_failover on via setVpnGateConfig, which
	// refreshes right after).
	vpnGateFailoverSweepLocked()
	if switched > 0 {
		if err := restartAfterVpnGateFailover(); err != nil {
			logger.Warning("vpngate failover: core restart after offline switch: ", err)
		}
	}
}

// restartAfterVpnGateFailover reloads routing after a switch: the
// generated auth_user rule names the new node's endpoint tag, which
// only a config rebuild picks up, so this is the same core restart a
// manual re-pin does. A stopped or maintenance-held core is not an
// error -- the stored pin applies at the next start.
func restartAfterVpnGateFailover() error {
	svc := &VpnGateService{}
	if corePtr == nil || svc.inMaintenance() || !corePtr.IsRunning() {
		return nil
	}
	vpnGateRestartGeneration.Add(1)
	vpnGateRestarting.Store(true)
	err := svc.RestartCore()
	vpnGateRestarting.Store(false)
	if err != nil {
		return err
	}
	prewarmVpnGateHealth()
	return nil
}
