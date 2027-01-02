package service

// Standby prewarm for VPN Gate failover.
//
// A dead pinned exit used to be replaced from the batch-probe cache:
// the candidate was measured usable at some earlier probe run, then
// the switch restarted the core and the new tunnel still had to
// handshake -- and if that candidate had died meanwhile, the pin
// waited out another connecting timeout before moving again. Now
// each country that actually has a pinned exit (per-client pin or
// the manual selection) keeps one standby node warm: a live endpoint
// in the running core, not routed to, probed for its real exit IP
// every vpnGateStandbyReprobeInterval. Failover prefers the standby
// -- measured usable seconds ago, not at the last batch run -- and
// a connecting pin with a ready standby is judged dead after
// vpnGateConnectingTimeoutStandby instead of the full grace, since
// the replacement is already proven. After a switch consumes the
// standby, the next maintain pass warms a new one.
//
// Boundaries: only countries with a pin get a standby (resource use
// stays proportional to assigned exits); a standby is never a node
// another pin uses, never another country's node, and never routed
// to until a switch pins it through the normal failover path. The
// standby endpoint lives only in the running core (no database row),
// so a core restart drops it and the maintain pass re-adds it.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
	"github.com/alireza0/s-ui/logger"

	"gorm.io/gorm"
)

const (
	// vpnGateStandbyReprobeInterval is how often a ready standby's
	// exit IP is re-measured, so "ready" never means "was usable at
	// the last batch probe".
	vpnGateStandbyReprobeInterval = 30 * time.Second
	// vpnGateStandbyConnectTimeout bounds how long a standby may sit
	// connecting before it is replaced with another candidate.
	vpnGateStandbyConnectTimeout = 90 * time.Second
	// vpnGateStandbyFailures replaces a standby after this many
	// consecutive failed exit-IP probes (or an exit IP change).
	vpnGateStandbyFailures = 2
)

type vpnGateStandby struct {
	country   string // upper-case country code
	nodeID    string
	tag       string
	exitIP    string
	ready     bool
	failures  int
	addedAt   time.Time
	lastCheck time.Time
}

var (
	vpnGateStandbyMu      sync.Mutex
	vpnGateStandbys       = map[string]*vpnGateStandby{} // by upper-case country
	vpnGateStandbyRunning sync.Mutex                     // single-flight maintain
)

func vpnGateStandbyTag(country, nodeID string) string {
	sum := sha256.Sum256([]byte(nodeID))
	return vpnGateTagPrefix + "standby-" + strings.ToLower(country) + "-" +
		hex.EncodeToString(sum[:8])
}

// vpnGateStandbyReady reports whether country has a standby measured
// usable recently enough to prefer and to shorten the connecting
// judgement for.
func vpnGateStandbyReady(country string) bool {
	vpnGateStandbyMu.Lock()
	defer vpnGateStandbyMu.Unlock()
	standby := vpnGateStandbys[strings.ToUpper(country)]
	return standby != nil && standby.ready &&
		time.Since(standby.lastCheck) < 3*vpnGateStandbyReprobeInterval
}

// vpnGateStandbyNode returns the ready standby node id for country.
func vpnGateStandbyNode(country string) (string, bool) {
	vpnGateStandbyMu.Lock()
	defer vpnGateStandbyMu.Unlock()
	standby := vpnGateStandbys[strings.ToUpper(country)]
	if standby == nil || !standby.ready ||
		time.Since(standby.lastCheck) >= 3*vpnGateStandbyReprobeInterval {
		return "", false
	}
	return standby.nodeID, true
}

// vpnGateStandbyConsumed drops the standby entry a switch just
// pinned; the next maintain pass warms a replacement. The endpoint
// itself is left for the core restart the switch performs (and the
// maintain pass removes it if that restart did not happen, since
// its node is pinned now).
func vpnGateStandbyConsumed(nodeID string) {
	vpnGateStandbyMu.Lock()
	defer vpnGateStandbyMu.Unlock()
	for country, standby := range vpnGateStandbys {
		if standby.nodeID == nodeID {
			delete(vpnGateStandbys, country)
		}
	}
}

// vpnGateUsedCountries lists the countries with a pinned exit:
// per-client pins and the manual selection.
func vpnGateUsedCountries(db *gorm.DB) map[string]bool {
	used := map[string]bool{}
	if db.Migrator().HasTable(&model.ClientExit{}) {
		var mappings []model.ClientExit
		if err := db.Find(&mappings).Error; err == nil {
			for _, mapping := range mappings {
				if _, isNode := parseClientExitNode(mapping.Exit); isNode &&
					mapping.Country != "" {
					used[strings.ToUpper(mapping.Country)] = true
				}
			}
		}
	}
	if sel, err := getVpnGateSelection(db); err == nil && sel.Manual &&
		sel.Country != "" {
		used[strings.ToUpper(sel.Country)] = true
	}
	return used
}

// vpnGateTagCountry resolves a materialised tag to its pin's
// country, "" when the tag carries no pin.
func vpnGateTagCountry(db *gorm.DB, tag string) string {
	clients, manual, nodeID := vpnGateFailoverScopes(db, tag)
	if len(clients) == 0 && !manual {
		return ""
	}
	if manual {
		if sel, err := getVpnGateSelection(db); err == nil {
			return strings.ToUpper(sel.Country)
		}
		return ""
	}
	var mapping model.ClientExit
	if err := db.Where("client_name = ?", clients[0]).Limit(1).
		Find(&mapping).Error; err == nil && mapping.Country != "" {
		return strings.ToUpper(mapping.Country)
	}
	var nodes []model.VpnGateNode
	if db.Migrator().HasTable(&model.VpnGateNode{}) &&
		db.Select("hostname", "ip", "country_short").Find(&nodes).Error == nil {
		for _, node := range nodes {
			if vpnGateNodeID(node) == nodeID {
				return strings.ToUpper(node.CountryShort)
			}
		}
	}
	return ""
}

// vpnGateTagPinned reports whether a materialised tag carries a
// pinned exit (per-client pin or manual selection) that failover
// can move.
func vpnGateTagPinned(tag string) bool {
	db := database.GetDB()
	if db == nil {
		return false
	}
	clients, manual, _ := vpnGateFailoverScopes(db, tag)
	return len(clients) > 0 || manual
}

// vpnGateConnectingTimeoutFor is the connecting judgement for a
// tag: a pinned exit is judged dead after thirty seconds of
// connecting, standby or not -- the replacement comes from the
// warmed standby when one is ready and from the probe cache's
// measured-usable same-country nodes otherwise. Unpinned group
// members keep the full grace (urltest routes around them).
func vpnGateConnectingTimeoutFor(tag string) time.Duration {
	if vpnGateTagPinned(tag) {
		return vpnGateConnectingTimeoutStandby
	}
	return vpnGateConnectingTimeout
}

// maintainVpnGateStandbys is one standby upkeep pass, called from
// the health monitor loop. It runs in the background (probes take
// seconds) and single-flight, so monitor ticks never stack passes.
func maintainVpnGateStandbys() {
	if !vpnGateStandbyRunning.TryLock() {
		return
	}
	go func() {
		defer vpnGateStandbyRunning.Unlock()
		vpnGateStandbyPass(context.Background())
	}()
}

func vpnGateStandbyPass(ctx context.Context) {
	probe := vpnGateCore()
	db := database.GetDB()
	if probe == nil || !probe.IsRunning() || db == nil ||
		vpnGateRestarting.Load() {
		return
	}
	cfg, err := (&VpnGateService{}).GetVpnGateConfig()
	if err != nil || !cfg.Enabled || !cfg.AutoFailover ||
		!vpnGateWarpFreePresent(db) {
		vpnGateDropAllStandbys(probe)
		return
	}
	used := vpnGateUsedCountries(db)
	pinned := vpnGatePinnedNodeIDs(db, "", false)
	if sel, err := getVpnGateSelection(db); err == nil && sel.Manual {
		pinned[sel.NodeID] = true
	}

	// Drop standbys for countries no longer pinned, and standbys
	// whose node became pinned (consumed by a switch whose restart
	// did not drop the endpoint).
	vpnGateStandbyMu.Lock()
	var drop []*vpnGateStandby
	for country, standby := range vpnGateStandbys {
		if !used[country] || pinned[standby.nodeID] {
			drop = append(drop, standby)
			delete(vpnGateStandbys, country)
		}
	}
	vpnGateStandbyMu.Unlock()
	for _, standby := range drop {
		_ = probe.RemoveEndpoint(standby.tag)
	}

	for country := range used {
		vpnGateStandbyCountry(ctx, probe, db, cfg, country, pinned)
	}
}

func vpnGateDropAllStandbys(probe vpnGateCoreProbe) {
	vpnGateStandbyMu.Lock()
	var drop []*vpnGateStandby
	for country, standby := range vpnGateStandbys {
		drop = append(drop, standby)
		delete(vpnGateStandbys, country)
	}
	vpnGateStandbyMu.Unlock()
	for _, standby := range drop {
		_ = probe.RemoveEndpoint(standby.tag)
	}
}

// vpnGateStandbyCountry advances one country's standby: probe the
// existing one, replace it when it died, or warm a new candidate.
func vpnGateStandbyCountry(ctx context.Context, probe vpnGateCoreProbe,
	db *gorm.DB, cfg *VpnGateConfig, country string, pinned map[string]bool) {
	vpnGateStandbyMu.Lock()
	standby := vpnGateStandbys[country]
	vpnGateStandbyMu.Unlock()

	if standby != nil {
		status := probe.OpenVPNEndpointStatus(standby.tag)
		switch {
		case !status.Found:
			// Core restarted under it: re-add the same node.
			if err := vpnGateAddStandbyEndpoint(probe, db, standby); err != nil {
				vpnGateReplaceStandby(probe, country, standby)
				return
			}
			vpnGateStandbyMu.Lock()
			standby.ready = false
			standby.addedAt = time.Now()
			vpnGateStandbyMu.Unlock()
			return
		case status.Ready():
			if standby.ready &&
				time.Since(standby.lastCheck) < vpnGateStandbyReprobeInterval {
				return
			}
			exit := probe.CheckExitIPContext(ctx, standby.tag, vpnGateFastProbeTimeout)
			vpnGateStandbyMu.Lock()
			standby.lastCheck = time.Now()
			switch {
			case exit.OK && (standby.exitIP == "" || standby.exitIP == exit.IP):
				standby.exitIP = exit.IP
				standby.ready = true
				standby.failures = 0
				vpnGateStandbyMu.Unlock()
				return
			case exit.OK: // exit IP changed: not the node we measured
				standby.failures = vpnGateStandbyFailures
			default:
				standby.failures++
			}
			standby.ready = false
			dead := standby.failures >= vpnGateStandbyFailures
			vpnGateStandbyMu.Unlock()
			if dead {
				vpnGateReplaceStandby(probe, country, standby)
			}
			return
		case status.Terminal():
			vpnGateReplaceStandby(probe, country, standby)
			return
		default: // connecting
			if time.Since(standby.addedAt) > vpnGateStandbyConnectTimeout {
				vpnGateReplaceStandby(probe, country, standby)
			}
			return
		}
	}

	// Warm a new standby: best measured-usable same-country node
	// that no pin and no other standby uses.
	exclude := map[string]bool{}
	for id := range pinned {
		exclude[id] = true
	}
	vpnGateStandbyMu.Lock()
	for _, other := range vpnGateStandbys {
		exclude[other.nodeID] = true
	}
	vpnGateStandbyMu.Unlock()
	candidate, ok := pickVpnGateFailoverCandidateMode(db, country, "",
		exclude, cfg, time.Now(), false)
	if !ok {
		return // no usable candidate yet; a later pass retries
	}
	nodeID := vpnGateNodeID(candidate)
	standby = &vpnGateStandby{
		country: country,
		nodeID:  nodeID,
		tag:     vpnGateStandbyTag(country, nodeID),
		addedAt: time.Now(),
	}
	if err := vpnGateAddStandbyEndpoint(probe, db, standby); err != nil {
		logger.Warning("vpngate standby: add ", standby.tag, ": ", err)
		return
	}
	vpnGateStandbyMu.Lock()
	vpnGateStandbys[country] = standby
	vpnGateStandbyMu.Unlock()
	logger.Info("vpngate standby: warming ", nodeID, " (", country,
		") as failover standby")
}

func vpnGateReplaceStandby(probe vpnGateCoreProbe, country string,
	standby *vpnGateStandby) {
	_ = probe.RemoveEndpoint(standby.tag)
	vpnGateStandbyMu.Lock()
	if vpnGateStandbys[country] == standby {
		delete(vpnGateStandbys, country)
	}
	vpnGateStandbyMu.Unlock()
	logger.Info("vpngate standby: ", standby.nodeID, " (", country,
		") no longer usable, warming a replacement")
}

// vpnGateAddStandbyEndpoint adds the standby's endpoint to the
// running core (same construction as a pinned node's, detour
// warp-free). No database row: routing never names this tag until
// a switch pins the node through the normal path.
func vpnGateAddStandbyEndpoint(probe vpnGateCoreProbe, db *gorm.DB,
	standby *vpnGateStandby) error {
	var nodes []model.VpnGateNode
	if err := db.Find(&nodes).Error; err != nil {
		return err
	}
	for _, node := range nodes {
		if vpnGateNodeID(node) != standby.nodeID {
			continue
		}
		node.Tag = standby.tag
		endpoint, err := vpnGateEndpoint(node)
		if err != nil {
			return err
		}
		ext, _ := json.Marshal(map[string]string{
			"managed": "vpngate-standby", "node_id": standby.nodeID})
		endpoint.Ext = ext
		config, err := endpoint.MarshalJSON()
		if err != nil {
			return err
		}
		return probe.AddEndpoint(config)
	}
	return errVpnGateStandbyGone
}

var errVpnGateStandbyGone = &vpnGateStandbyGoneError{}

type vpnGateStandbyGoneError struct{}

func (*vpnGateStandbyGoneError) Error() string {
	return "standby node left the pool"
}
