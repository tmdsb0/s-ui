// VPN Gate exit pool backend: the public VPN Gate server list
// (https://www.vpngate.net/api/iphone/) fetched into a pool table, a
// keyword heuristic that guesses whether each volunteer server sits on a
// residential or a datacenter connection, and the best few materialised as
// managed openvpn-client endpoints detouring through the free node
// (warp-free) behind one urltest group, exit-vpngate. Route rules name
// exit-vpngate; the endpoints behind it are replaced on every refresh.
//
// Fail-closed throughout: with no selected nodes, with the pool disabled,
// or while warp-free does not exist yet, exit-vpngate is a block outbound
// (or absent, if it never existed) -- it never falls back to a direct
// egress that would leak the panel host's own address. A failed fetch or
// parse keeps the previous pool and its endpoints untouched and records
// the error in the vpngate_last_error setting.
//
// The residential/datacenter class is a heuristic over the operator and
// hostname strings the list publishes. It is not a verified determination
// -- a volunteer can name a datacenter box anything -- and the status
// output says so; class_reason records the keyword that decided each row.
package service

import (
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/alireza0/s-ui/core"
	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
	"github.com/alireza0/s-ui/logger"
	"github.com/alireza0/s-ui/util/common"

	"gorm.io/gorm"
)

// VpnGateExitTag is the fixed tag of the exit group route rules name. It is
// a urltest outbound over the selected vpngate-* endpoints, or a block
// outbound when nothing is selected (fail-closed).
const VpnGateExitTag = "exit-vpngate"

// vpnGateTagPrefix prefixes every managed endpoint tag:
// vpngate-<country lowercase>-<sequence within that country>.
const vpnGateTagPrefix = "vpngate-"

const (
	vpnGateListURL      = "https://www.vpngate.net/api/iphone/"
	vpnGateFetchTimeout = 30 * time.Second
	// The list is ~190 servers with a base64 config each, a megabyte or
	// two; 16 MiB leaves room to grow while bounding a hostile or broken
	// response.
	vpnGateMaxListBytes = 16 << 20
)

// Setting keys. They are deliberately not in defaultValueMap (setting.go):
// the generic settings form must not offer them, and the defaults live
// here, next to the only reader. GetAllSetting already withholds unknown
// keys from the form, and SettingService.Save rejects them.
const (
	settingVpnGateEnabled      = "vpngate_enabled"
	settingVpnGateCountries    = "vpngate_countries"
	settingVpnGateLimit        = "vpngate_limit"
	settingVpnGateRefreshHours = "vpngate_refresh_hours"
	settingVpnGateLastRefresh  = "vpngate_last_refresh"
	settingVpnGateLastError    = "vpngate_last_error"
	// Manual exit selection (setVpnGateSelection): mode auto|manual plus,
	// for manual, the stable node id and the ip/country it had when picked,
	// so the status can still name the pick after it leaves the pool.
	settingVpnGateSelectionMode    = "vpngate_selection_mode"
	settingVpnGateSelectionNodeID  = "vpngate_selection_node_id"
	settingVpnGateSelectionIP      = "vpngate_selection_ip"
	settingVpnGateSelectionCountry = "vpngate_selection_country"
	// settingVpnGateSelectionAlert is why a dead manual pick was not
	// replaced by same-country failover (see service/vpngate_failover.go).
	settingVpnGateSelectionAlert = "vpngate_selection_alert"
	// Batch probing of the whole selected-country pool and same-country
	// automatic failover (service/vpngate_probe.go,
	// service/vpngate_failover.go).
	settingVpnGateProbeIntervalMinutes = "vpngate_probe_interval_minutes"
	settingVpnGateAutoFailover         = "vpngate_auto_failover"
	settingVpnGateProbeLastStart       = "vpngate_probe_last_start"
	settingVpnGateProbeLastRun         = "vpngate_probe_last_run"
)

const (
	vpnGateDefaultLimit        = 8
	vpnGateMaxLimit            = 32
	vpnGateDefaultRefreshHours = 6
	vpnGateMaxRefreshHours     = 168 // one week
	// Batch probing runs every 15 minutes by default; 0 turns the
	// schedule off (a manual startVpnGateProbe still works).
	vpnGateDefaultProbeIntervalMinutes = 15
	vpnGateMaxProbeIntervalMinutes     = 1440 // one day
)

// VpnGate class values, as stored in model.VpnGateNode.Class.
const (
	VpnGateClassResidential = "residential"
	VpnGateClassDatacenter  = "datacenter"
	VpnGateClassUnknown     = "unknown"
)

// vpnGateClassNote is carried in every pool status so the heuristic nature
// of the classification reaches whoever reads the API, not just this file.
func (s *VpnGateService) testVpnGateSingleNode(ctx context.Context, selector VpnGateNodeSelector) ([]VpnGateNodeTest, error) {
	db := database.GetDB()
	var nodes []model.VpnGateNode
	if err := db.Find(&nodes).Error; err != nil {
		return nil, err
	}
	var node *model.VpnGateNode
	for i := range nodes {
		if selector.matches(nodes[i]) {
			node = &nodes[i]
			break
		}
	}
	if node == nil {
		return nil, common.NewError("node not in the VPN Gate pool; refresh the pool and try again")
	}
	var endpoints []model.Endpoint
	if err := db.Find(&endpoints).Error; err != nil {
		return nil, err
	}
	id := vpnGateNodeID(*node)
	if tag := vpnGateMaterialisedNodeTags(nodes, endpoints)[id]; tag != "" {
		return []VpnGateNodeTest{testVpnGateNode(ctx, VpnGateSelectedNode{ID: id, Tag: tag})}, nil
	}
	// Not materialised: dial it through a temporary probe endpoint.
	// The result carries the row's own tag/id so the caller can match
	// it back to the row, never the temporary endpoint's tag.
	result := vpnGateProbeNodeFn(ctx, *node, "")
	if ctx.Err() == nil {
		storeVpnGateProbeState(result)
	}
	return []VpnGateNodeTest{{
		ID:        id,
		Tag:       node.Tag,
		OK:        result.category == VpnGateTestOK,
		Category:  result.category,
		ExitIP:    result.exitIP,
		DelayMs:   uint16(result.latency),
		LatencyMs: result.latency,
		Error:     result.errText,
	}}, nil
}

const vpnGateClassNote = "class is a keyword heuristic over operator/hostname, not a verified residential/datacenter determination"

// VpnGateConfig is the operator's pool configuration. Countries holds
// ISO country codes (the list's CountryShort); empty means every country.
// ProbeIntervalMinutes is the batch-probe schedule (0 = off, manual
// probes still work); AutoFailover lets a dead pinned node (per-client
// pin or the manual selection) be replaced by the lowest-latency usable
// node of the same country instead of failing closed.
type VpnGateConfig struct {
	Enabled              bool     `json:"enabled"`
	Countries            []string `json:"countries"`
	Limit                int      `json:"limit"`
	RefreshHours         int      `json:"refresh_hours"`
	ProbeIntervalMinutes int      `json:"probe_interval_minutes"`
	AutoFailover         bool     `json:"auto_failover"`
}

// VpnGateSelection is the operator's exit selection as the status reports
// it: auto (the urltest group over the ranked pool) or manual (one pinned
// pool node). Online is false only for a manual pick that is no longer in
// the pool; the pick is kept and the exit fails closed until the operator
// picks another node or returns to auto.
type VpnGateSelection struct {
	Mode    string `json:"mode"` // "auto" or "manual"
	NodeID  string `json:"node_id"`
	IP      string `json:"ip"`
	Country string `json:"country"`
	Online  bool   `json:"online"`
	// LastSwitch is the most recent automatic same-country failover of
	// the manual pick, when one has happened; Alert is set while the
	// pick is dead but could not be replaced (auto_failover off, or no
	// usable same-country node) and the exit fails closed.
	LastSwitch *VpnGateSwitchInfo `json:"last_switch,omitempty"`
	Alert      string             `json:"alert,omitempty"`
}

// vpnGateNodeID is a pool row's stable identity across refreshes: the
// hostname and IP the list publishes for it (the same pair parseVpnGateList
// de-duplicates on). The row's database id is not stable -- a refresh
// replaces every row -- so manual selection names nodes by this instead.
func vpnGateNodeID(node model.VpnGateNode) string {
	return strings.ToLower(node.Hostname) + "|" + node.IP
}

// VpnGateSelectedNode is one pool row as the status reports it, in both
// the selected list and the full nodes list. It never carries the OpenVPN
// configuration text. Selected is true only for the manually pinned node
// (selection.mode == "manual"); in auto mode no row is marked, the group
// membership is the selected list itself.
type VpnGateSelectedNode struct {
	ID           string `json:"id"`
	Selected     bool   `json:"selected"`
	Hostname     string `json:"hostname"`
	IP           string `json:"ip"`
	CountryLong  string `json:"country_long"`
	CountryShort string `json:"country_short"`
	Ping         int    `json:"ping"`
	Speed        int64  `json:"speed"`
	Sessions     int    `json:"sessions"`
	Operator     string `json:"operator"`
	Score        int64  `json:"score"`
	Class        string `json:"class"`
	ClassReason  string `json:"class_reason"`
	Tag          string `json:"tag"`
	// Health is the node's measured exit health: the live registry for
	// a materialised node (service/vpngate_health.go), else the
	// persisted batch-probe cache for a pool row that was probed
	// through a temporary endpoint (service/vpngate_probe.go, stale
	// once older than twice the probe interval), else unknown.
	Health VpnGateHealth `json:"health"`
}

// VpnGateTest is the last TestVpnGate result, kept in memory only, like
// FreeNodeTest: it describes the running core, and a panel restart should
// not resurrect a stale exit IP as if it were current.
type VpnGateTest struct {
	OK bool `json:"ok"`
	// Category classifies the outcome: ok, timeout (still connecting
	// at the wait deadline), auth_failed, unreachable or error.
	Category  string    `json:"category"`
	ExitIP    string    `json:"exit_ip,omitempty"`
	DelayMs   uint16    `json:"delay_ms,omitempty"`
	LatencyMs int       `json:"latency_ms"`
	Error     string    `json:"error,omitempty"`
	TestedAt  time.Time `json:"tested_at"`
}

// VpnGatePoolStatus is what GetVpnGatePool returns.
type VpnGatePoolStatus struct {
	Config    VpnGateConfig    `json:"config"`
	Selection VpnGateSelection `json:"selection"`
	Total     int              `json:"total"`
	Countries map[string]int   `json:"countries"` // pool rows per CountryShort
	// Nodes is every pool row, best first, so a manual pick can be made
	// from the whole pool; Selected is the rows materialised behind
	// exit-vpngate (the ranked few in auto, the pinned node in manual).
	Nodes    []VpnGateSelectedNode `json:"nodes"`
	Selected []VpnGateSelectedNode `json:"selected"`
	// LastRefresh is the unix time of the last successful refresh, 0 when
	// the pool has never been refreshed. LastError is the most recent
	// refresh failure; a success clears it.
	LastRefresh int64  `json:"last_refresh"`
	LastError   string `json:"last_error,omitempty"`
	// WarpFreePresent reports whether a free-node object holds the
	// warp-free tag. Without it the endpoints cannot be materialised:
	// their detour would name a tag that does not exist and the core
	// would refuse to start.
	WarpFreePresent bool   `json:"warp_free_present"`
	ExitTag         string `json:"exit_tag"`
	// Materialized reports whether the stored endpoint/group objects match
	// the selected rows (as opposed to the pool being stored only, while
	// disabled or waiting for warp-free).
	Materialized bool         `json:"materialized"`
	Note         string       `json:"note,omitempty"`
	ClassNote    string       `json:"class_note"`
	LastTest     *VpnGateTest `json:"last_test,omitempty"`
	// Probe is the batch-probe summary (the same shape getVpnGateProbe
	// returns): whether a run is in progress, its progress, and the
	// configured interval / auto_failover switch.
	Probe VpnGateProbeStatus `json:"probe"`
}

type VpnGateService struct {
	ConfigService
}

var (
	// vpnGateRefreshMu serialises refreshes: the timer and a manual
	// refresh must not interleave pool replacement and materialisation.
	// A second caller is refused rather than queued, so a manual refresh
	// pressed during a timer run says so instead of hanging.
	vpnGateRefreshMu sync.Mutex

	// vpnGateRefreshActive is set while a refresh/selection change
	// holds vpnGateRefreshMu and is replacing the pool or restarting
	// the core, so the batch probe (manual or scheduled) does not run
	// into it: its temporary endpoints would die with the restart and
	// its targets would describe the old pool.
	vpnGateRefreshActive atomic.Bool

	vpnGateTestMu   sync.Mutex
	vpnGateLastTest *VpnGateTest

	// vpnGateFetch is the list download, a variable so tests can inject a
	// fixture (or a failure) without a network.
	vpnGateFetch = fetchVpnGateList
)

// --- settings ---------------------------------------------------------------

func vpnGateSetting(db *gorm.DB, key string) (string, bool, error) {
	var setting model.Setting
	err := db.Where("key = ?", key).Limit(1).Find(&setting).Error
	if err != nil {
		return "", false, err
	}
	if setting.Key == "" {
		return "", false, nil
	}
	return setting.Value, true, nil
}

func setVpnGateSetting(tx *gorm.DB, key, value string) error {
	res := tx.Model(model.Setting{}).Where("key = ?", key).Update("value", value)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return tx.Create(&model.Setting{Key: key, Value: value}).Error
	}
	return nil
}

// normalizeVpnGateCountries upper-cases, validates and de-duplicates the
// configured country codes. An invalid entry is an error here (the Set
// path); the Get path filters instead, so a hand-edited setting cannot
// wedge the status.
func normalizeVpnGateCountries(countries []string) ([]string, error) {
	seen := map[string]bool{}
	normalized := []string{}
	for _, country := range countries {
		country = strings.ToUpper(strings.TrimSpace(country))
		if country == "" {
			continue
		}
		if len(country) != 2 || country[0] < 'A' || country[0] > 'Z' || country[1] < 'A' || country[1] > 'Z' {
			return nil, common.NewErrorf("invalid country code %q: want a two-letter code such as JP", country)
		}
		if seen[country] {
			continue
		}
		seen[country] = true
		normalized = append(normalized, country)
	}
	if len(normalized) > 32 {
		return nil, common.NewError("at most 32 countries can be selected")
	}
	return normalized, nil
}

func validateVpnGateConfig(cfg *VpnGateConfig) error {
	countries, err := normalizeVpnGateCountries(cfg.Countries)
	if err != nil {
		return err
	}
	cfg.Countries = countries
	if cfg.Limit < 1 || cfg.Limit > vpnGateMaxLimit {
		return common.NewErrorf("vpngate limit must be between 1 and %d", vpnGateMaxLimit)
	}
	if cfg.RefreshHours < 1 || cfg.RefreshHours > vpnGateMaxRefreshHours {
		return common.NewErrorf("vpngate refresh interval must be between 1 and %d hours", vpnGateMaxRefreshHours)
	}
	if cfg.ProbeIntervalMinutes < 0 || cfg.ProbeIntervalMinutes > vpnGateMaxProbeIntervalMinutes {
		return common.NewErrorf("vpngate probe interval must be 0 (off) or between 1 and %d minutes", vpnGateMaxProbeIntervalMinutes)
	}
	return nil
}

// GetVpnGateConfig reads the stored configuration over the defaults
// (disabled, all countries, 8 nodes, refresh every 6 hours). A stored
// value that does not parse or is out of range falls back to its default:
// the settings are only written through SetVpnGateConfig, which validates,
// so a bad value means a hand-edited database, and the status should
// still answer.
func (s *VpnGateService) GetVpnGateConfig() (*VpnGateConfig, error) {
	return s.vpnGateConfigFrom(database.GetDB())
}

// vpnGateConfigFrom is GetVpnGateConfig against a given handle, so a
// transaction that is deciding materialisation reads the configuration
// it will commit with.
func (s *VpnGateService) vpnGateConfigFrom(db *gorm.DB) (*VpnGateConfig, error) {
	cfg := &VpnGateConfig{
		Countries:            []string{},
		Limit:                vpnGateDefaultLimit,
		RefreshHours:         vpnGateDefaultRefreshHours,
		ProbeIntervalMinutes: vpnGateDefaultProbeIntervalMinutes,
		AutoFailover:         true,
	}
	if value, ok, err := vpnGateSetting(db, settingVpnGateEnabled); err != nil {
		return nil, err
	} else if ok {
		cfg.Enabled, _ = strconv.ParseBool(value)
	}
	if value, ok, err := vpnGateSetting(db, settingVpnGateCountries); err != nil {
		return nil, err
	} else if ok && value != "" {
		countries, err := normalizeVpnGateCountries(strings.Split(value, ","))
		if err == nil {
			cfg.Countries = countries
		}
	}
	if value, ok, err := vpnGateSetting(db, settingVpnGateLimit); err != nil {
		return nil, err
	} else if ok {
		if limit, err := strconv.Atoi(value); err == nil && limit >= 1 && limit <= vpnGateMaxLimit {
			cfg.Limit = limit
		}
	}
	if value, ok, err := vpnGateSetting(db, settingVpnGateRefreshHours); err != nil {
		return nil, err
	} else if ok {
		if hours, err := strconv.Atoi(value); err == nil && hours >= 1 && hours <= vpnGateMaxRefreshHours {
			cfg.RefreshHours = hours
		}
	}
	if value, ok, err := vpnGateSetting(db, settingVpnGateProbeIntervalMinutes); err != nil {
		return nil, err
	} else if ok {
		if minutes, err := strconv.Atoi(value); err == nil && minutes >= 0 && minutes <= vpnGateMaxProbeIntervalMinutes {
			cfg.ProbeIntervalMinutes = minutes
		}
	}
	if value, ok, err := vpnGateSetting(db, settingVpnGateAutoFailover); err != nil {
		return nil, err
	} else if ok {
		if enabled, err := strconv.ParseBool(value); err == nil {
			cfg.AutoFailover = enabled
		}
	}
	return cfg, nil
}

// SetVpnGateConfig validates and stores the configuration. It does not
// refresh the pool or restart the core: the caller decides when the new
// selection takes effect, normally by calling RefreshVpnGate right after
// (which also re-materialises under the new countries/limit, and tears
// the exit down to block when Enabled went false).
func (s *VpnGateService) SetVpnGateConfig(cfg VpnGateConfig) (*VpnGateConfig, error) {
	if err := validateVpnGateConfig(&cfg); err != nil {
		return nil, err
	}
	db := database.GetDB()
	err := db.Transaction(func(tx *gorm.DB) error {
		for key, value := range map[string]string{
			settingVpnGateEnabled:              strconv.FormatBool(cfg.Enabled),
			settingVpnGateCountries:            strings.Join(cfg.Countries, ","),
			settingVpnGateLimit:                strconv.Itoa(cfg.Limit),
			settingVpnGateRefreshHours:         strconv.Itoa(cfg.RefreshHours),
			settingVpnGateProbeIntervalMinutes: strconv.Itoa(cfg.ProbeIntervalMinutes),
			settingVpnGateAutoFailover:         strconv.FormatBool(cfg.AutoFailover),
		} {
			if err := setVpnGateSetting(tx, key, value); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	MarkUpdated()
	return &cfg, nil
}

// vpnGateSelection is the stored manual-selection record. Mode is "auto"
// unless the setting says "manual" with a node id: a half-written or
// hand-edited record must not pin the exit to nothing.
type vpnGateSelection struct {
	Manual  bool
	NodeID  string
	IP      string
	Country string
}

func getVpnGateSelection(db *gorm.DB) (*vpnGateSelection, error) {
	sel := &vpnGateSelection{}
	for _, item := range []struct {
		key string
		dst *string
	}{
		{settingVpnGateSelectionNodeID, &sel.NodeID},
		{settingVpnGateSelectionIP, &sel.IP},
		{settingVpnGateSelectionCountry, &sel.Country},
	} {
		value, ok, err := vpnGateSetting(db, item.key)
		if err != nil {
			return nil, err
		}
		if ok {
			*item.dst = value
		}
	}
	mode, _, err := vpnGateSetting(db, settingVpnGateSelectionMode)
	if err != nil {
		return nil, err
	}
	sel.Manual = mode == "manual" && sel.NodeID != ""
	if !sel.Manual {
		sel.NodeID, sel.IP, sel.Country = "", "", ""
	}
	return sel, nil
}

func storeVpnGateSelection(tx *gorm.DB, sel *vpnGateSelection) error {
	mode := "auto"
	if sel.Manual {
		mode = "manual"
	}
	for key, value := range map[string]string{
		settingVpnGateSelectionMode:    mode,
		settingVpnGateSelectionNodeID:  sel.NodeID,
		settingVpnGateSelectionIP:      sel.IP,
		settingVpnGateSelectionCountry: sel.Country,
	} {
		if err := setVpnGateSetting(tx, key, value); err != nil {
			return err
		}
	}
	return nil
}

// status renders the selection for the API against the current pool: a
// manual pick still in the pool reports that row's ip/country and
// online=true; a pick that has left the pool keeps its recorded ip/country
// with online=false. Auto has no pinned node and is always online.
func (sel *vpnGateSelection) status(nodes []model.VpnGateNode) VpnGateSelection {
	if !sel.Manual {
		return VpnGateSelection{Mode: "auto", Online: true}
	}
	status := VpnGateSelection{
		Mode: "manual", NodeID: sel.NodeID, IP: sel.IP, Country: sel.Country,
	}
	for _, node := range nodes {
		if vpnGateNodeID(node) == sel.NodeID {
			status.IP = node.IP
			status.Country = node.CountryShort
			status.Online = true
			break
		}
	}
	return status
}

// VpnGateRefreshDue reports whether the scheduled refresh should run now:
// the pool is enabled and the last successful refresh is at least
// RefreshHours old (or never happened). The scheduler itself lives with
// the caller; this is the whole decision it needs.
func (s *VpnGateService) VpnGateRefreshDue(now time.Time) (bool, error) {
	cfg, err := s.GetVpnGateConfig()
	if err != nil {
		return false, err
	}
	if !cfg.Enabled {
		return false, nil
	}
	value, ok, err := vpnGateSetting(database.GetDB(), settingVpnGateLastRefresh)
	if err != nil {
		return false, err
	}
	if !ok {
		return true, nil
	}
	last, err := strconv.ParseInt(value, 10, 64)
	if err != nil || last <= 0 {
		return true, nil
	}
	return now.Unix() >= last+int64(cfg.RefreshHours)*3600, nil
}

// --- fetch and parse --------------------------------------------------------

// fetchVpnGateList downloads the server list with a bounded time and size.
func fetchVpnGateList(ctx context.Context) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, vpnGateFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, vpnGateListURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "s-ui (VPN Gate exit pool)")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, common.NewErrorf("fetch VPN Gate list: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, common.NewErrorf("fetch VPN Gate list: unexpected status %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, vpnGateMaxListBytes+1))
	if err != nil {
		return nil, common.NewErrorf("read VPN Gate list: %v", err)
	}
	if len(body) > vpnGateMaxListBytes {
		return nil, common.NewErrorf("VPN Gate list exceeds %d bytes", vpnGateMaxListBytes)
	}
	return body, nil
}

// vpnGateColumns are the list columns the pool reads, by header name. The
// header row is matched by name rather than position so a column the
// project adds or reorders does not silently shift every field.
var vpnGateColumns = []string{
	"HostName", "IP", "Score", "Ping", "Speed", "CountryLong",
	"CountryShort", "NumVpnSessions", "Operator", "OpenVPN_ConfigData_Base64",
}

// parseVpnGateList parses the api/iphone CSV: a "*vpn_servers" line, a
// "#HostName,..." header, one row per server (quoted fields may carry
// commas, spaces and apostrophes, e.g. in Operator), and a closing "*"
// line. Rows whose config does not base64-decode or does not parse as an
// OpenVPN client config with a remote and a CA are skipped -- they could
// never be materialised, and keeping them would let selection pick a
// node that then fails. A list with no usable row at all is an error, so
// the caller keeps the previous pool.
func parseVpnGateList(body []byte, fetchedAt int64) ([]model.VpnGateNode, error) {
	reader := csv.NewReader(strings.NewReader(string(body)))
	reader.FieldsPerRecord = -1
	reader.LazyQuotes = true
	records, err := reader.ReadAll()
	if err != nil {
		return nil, common.NewErrorf("parse VPN Gate list: %v", err)
	}

	var columns map[string]int
	headerFields := 0
	nodes := []model.VpnGateNode{}
	seen := map[string]bool{}
	skipped := 0
	for _, record := range records {
		if len(record) == 0 {
			continue
		}
		first := strings.TrimSpace(record[0])
		if first == "" && len(record) == 1 {
			continue
		}
		if columns == nil {
			if strings.TrimPrefix(first, "#") != "HostName" {
				continue // the *vpn_servers banner and anything before the header
			}
			columns = map[string]int{}
			headerFields = len(record)
			for i, name := range record {
				columns[strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(name), "#"))] = i
			}
			for _, name := range vpnGateColumns {
				if _, ok := columns[name]; !ok {
					return nil, common.NewErrorf("VPN Gate list has no %s column", name)
				}
			}
			continue
		}
		if strings.HasPrefix(first, "*") {
			continue // the closing "*" line
		}
		field := func(name string) string {
			// The config is the last column. A row with more fields
			// than the header has an unquoted comma in a free-text
			// column before it (Message, say); the config is still
			// the final field.
			if name == "OpenVPN_ConfigData_Base64" && len(record) > headerFields {
				return strings.TrimSpace(record[len(record)-1])
			}
			if i := columns[name]; i < len(record) {
				return strings.TrimSpace(record[i])
			}
			return ""
		}
		hostname, ip := field("HostName"), field("IP")
		configText, err := decodeVpnGateConfig(field("OpenVPN_ConfigData_Base64"))
		if hostname == "" || ip == "" || err != nil {
			skipped++
			continue
		}
		if _, err := parseVpnGateOpenVPN(configText); err != nil {
			skipped++
			continue
		}
		key := hostname + "|" + ip
		if seen[key] {
			continue
		}
		seen[key] = true
		node := model.VpnGateNode{
			Hostname:      hostname,
			IP:            ip,
			CountryLong:   field("CountryLong"),
			CountryShort:  strings.ToUpper(field("CountryShort")),
			Ping:          int(parseVpnGateNumber(field("Ping"))),
			Speed:         parseVpnGateNumber(field("Speed")),
			Sessions:      int(parseVpnGateNumber(field("NumVpnSessions"))),
			Operator:      field("Operator"),
			Score:         parseVpnGateNumber(field("Score")),
			OpenVPNConfig: configText,
			FetchedAt:     fetchedAt,
		}
		node.Class, node.ClassReason = classifyVpnGate(node.Operator, node.Hostname)
		nodes = append(nodes, node)
	}
	if columns == nil {
		return nil, common.NewError("VPN Gate list has no header row")
	}
	if len(nodes) == 0 {
		return nil, common.NewErrorf("VPN Gate list held no usable servers (%d rows skipped)", skipped)
	}
	if skipped > 0 {
		logger.Warning("vpngate: skipped ", skipped, " unusable rows in the server list")
	}
	return nodes, nil
}

func decodeVpnGateConfig(encoded string) (string, error) {
	compact := strings.Join(strings.Fields(encoded), "")
	if compact == "" {
		return "", common.NewError("empty OpenVPN config")
	}
	decoded, err := base64.StdEncoding.DecodeString(compact)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(compact)
		if err != nil {
			return "", err
		}
	}
	return string(decoded), nil
}

// parseVpnGateNumber reads the list's integer columns leniently: Ping is
// "-" for servers that did not answer, and a value that does not parse
// becomes 0, which selection sorts last rather than first.
func parseVpnGateNumber(value string) int64 {
	value = strings.TrimSpace(strings.ReplaceAll(value, ",", ""))
	if n, err := strconv.ParseInt(value, 10, 64); err == nil {
		return n
	}
	if f, err := strconv.ParseFloat(value, 64); err == nil {
		return int64(f)
	}
	return 0
}

// --- classification ---------------------------------------------------------

// Keyword lists for classifyVpnGate. Short keywords are matched on word
// boundaries (vpnGateBoundaryKeywords) so "isp" does not fire inside an
// unrelated word; the rest are substring matches, which is what catches
// "hetzner" inside a hostname.
var (
	vpnGateDatacenterKeywords = []string{
		"cloud", "hosting", "datacenter", "data center", "data-center",
		"server", "vps", "dedicated", "colocation", "colo",
		"amazon", "aws", "google", "gcp", "microsoft", "azure", "oracle",
		"hetzner", "ovh", "linode", "vultr", "digitalocean", "alibaba",
		"tencent", "contabo", "leaseweb",
	}
	vpnGateResidentialKeywords = []string{
		"isp", "telecom", "telecommunications", "broadband", "fiber",
		"fibre", "cable", "dsl", "mobile", "cellular", "residential",
		"internet service",
	}
	vpnGateBoundaryKeywords = map[string]bool{
		"isp": true, "dsl": true, "vps": true, "ovh": true, "aws": true,
		"gcp": true, "colo": true,
	}
)

func vpnGateKeywordHit(text, keyword string) bool {
	if !vpnGateBoundaryKeywords[keyword] {
		return strings.Contains(text, keyword)
	}
	for from := 0; ; {
		i := strings.Index(text[from:], keyword)
		if i < 0 {
			return false
		}
		start := from + i
		end := start + len(keyword)
		beforeOK := start == 0 || !isVpnGateLetter(text[start-1])
		afterOK := end == len(text) || !isVpnGateLetter(text[end])
		if beforeOK && afterOK {
			return true
		}
		from = start + 1
	}
}

func isVpnGateLetter(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9'
}

// classifyVpnGate guesses residential vs datacenter from the operator and
// hostname. Datacenter keywords win over residential ones: a cloud
// operator mentioning broadband in a product name is still a cloud. The
// reason names the keyword that hit, and every outcome is labelled a
// heuristic -- this is a sorting preference for the exit pool, never a
// claim about where a server really sits.
func classifyVpnGate(operator, hostname string) (string, string) {
	text := strings.ToLower(operator + " " + hostname)
	for _, keyword := range vpnGateDatacenterKeywords {
		if vpnGateKeywordHit(text, keyword) {
			return VpnGateClassDatacenter, fmt.Sprintf("operator/hostname contains %q (keyword heuristic, not verified)", keyword)
		}
	}
	for _, keyword := range vpnGateResidentialKeywords {
		if vpnGateKeywordHit(text, keyword) {
			return VpnGateClassResidential, fmt.Sprintf("operator/hostname contains %q (keyword heuristic, not verified)", keyword)
		}
	}
	return VpnGateClassUnknown, "no datacenter/residential keyword in operator/hostname (keyword heuristic, not verified)"
}

// --- selection --------------------------------------------------------------

func vpnGateClassRank(class string) int {
	switch class {
	case VpnGateClassResidential:
		return 0
	case VpnGateClassUnknown:
		return 1
	default: // datacenter, and anything unrecognised, last
		return 2
	}
}

// vpnGateLess orders candidates: residential first, unknown next,
// datacenter last; within a class lower ping first (ping <= 0, the list's
// "no answer", after every measured ping), then higher speed, then
// hostname so equal rows order deterministically across refreshes.
func vpnGateLess(a, b model.VpnGateNode) bool {
	if ra, rb := vpnGateClassRank(a.Class), vpnGateClassRank(b.Class); ra != rb {
		return ra < rb
	}
	pa, pb := a.Ping, b.Ping
	if pa <= 0 {
		pa = 1 << 30
	}
	if pb <= 0 {
		pb = 1 << 30
	}
	if pa != pb {
		return pa < pb
	}
	if a.Speed != b.Speed {
		return a.Speed > b.Speed
	}
	if a.Hostname != b.Hostname {
		return a.Hostname < b.Hostname
	}
	return a.IP < b.IP
}

// applyVpnGateSelection marks the chosen rows in nodes (in place) and
// assigns their endpoint tags, vpngate-<country>-<n> with n counting
// within the country in selection order. Rows outside the configured
// countries are never chosen; an empty country list chooses from all.
func applyVpnGateSelection(nodes []model.VpnGateNode, cfg *VpnGateConfig) {
	for i := range nodes {
		nodes[i].Selected = false
		nodes[i].Tag = ""
	}
	wanted := map[string]bool{}
	for _, country := range cfg.Countries {
		wanted[country] = true
	}
	candidates := []int{}
	for i := range nodes {
		if len(wanted) == 0 || wanted[nodes[i].CountryShort] {
			candidates = append(candidates, i)
		}
	}
	sort.Slice(candidates, func(x, y int) bool {
		return vpnGateLess(nodes[candidates[x]], nodes[candidates[y]])
	})
	if len(candidates) > cfg.Limit {
		candidates = candidates[:cfg.Limit]
	}
	perCountry := map[string]int{}
	for _, i := range candidates {
		country := strings.ToLower(nodes[i].CountryShort)
		if len(country) != 2 {
			country = "xx"
		}
		perCountry[country]++
		nodes[i].Selected = true
		nodes[i].Tag = fmt.Sprintf("%s%s-%d", vpnGateTagPrefix, country, perCountry[country])
	}
}

// applyVpnGateSelectionMode marks the rows behind exit-vpngate for the
// stored selection. Auto is the ranked selection above. Manual pins the
// one picked node -- overriding the country filter and limit, which are
// auto-mode ranking inputs -- and marks nothing when the pick is no
// longer in the pool, so the group materialises as block (fail-closed)
// rather than silently switching to another volunteer server.
func applyVpnGateSelectionMode(nodes []model.VpnGateNode, cfg *VpnGateConfig, sel *vpnGateSelection) {
	if sel == nil || !sel.Manual {
		applyVpnGateSelection(nodes, cfg)
		return
	}
	for i := range nodes {
		nodes[i].Selected = false
		nodes[i].Tag = ""
		if vpnGateNodeID(nodes[i]) == sel.NodeID {
			country := strings.ToLower(nodes[i].CountryShort)
			if len(country) != 2 {
				country = "xx"
			}
			nodes[i].Selected = true
			nodes[i].Tag = fmt.Sprintf("%s%s-1", vpnGateTagPrefix, country)
		}
	}
}

// selectedVpnGateNodes returns the selected rows in selection order.
func selectedVpnGateNodes(nodes []model.VpnGateNode) []model.VpnGateNode {
	selected := []model.VpnGateNode{}
	for _, node := range nodes {
		if node.Selected {
			selected = append(selected, node)
		}
	}
	sort.Slice(selected, func(i, j int) bool { return vpnGateLess(selected[i], selected[j]) })
	return selected
}

// --- OpenVPN config parsing -------------------------------------------------

// vpnGateOpenVPN is the part of a node's OpenVPN client configuration the
// sing-box openvpn-client endpoint needs (option/openvpn.go in the
// extended core).
type vpnGateOpenVPN struct {
	Server  string
	Port    int
	Network string // udp, udp4, udp6, tcp, tcp4 or tcp6
	Cipher  string
	Auth    string
	// DataCiphers is the config's data-ciphers list, upper-cased; empty
	// when the config names none.
	DataCiphers         []string
	DataCiphersFallback string
	CA                  string
	ClientCertificate   string
	ClientKey           string
	// ControlWrapType is "", "tls_auth", "tls_crypt" or "tls_crypt_v2";
	// ControlWrapKey is the inline key block and ControlWrapDirection
	// the key-direction mapped to the core's "client"/"server".
	ControlWrapType      string
	ControlWrapKey       string
	ControlWrapDirection string
	// AuthUserPass is set only by an uncommented auth-user-pass
	// directive. The published VPN Gate configs comment it out
	// (#auth-user-pass), and a commented directive must not enable
	// credentials the server never asked for.
	AuthUserPass bool
	// RemoteCertTLS is the remote-cert-tls value ("server"/"client").
	RemoteCertTLS string
	// VerifyX509Name / VerifyX509NameType from verify-x509-name.
	VerifyX509Name     string
	VerifyX509NameType string
	// Compression from comp-lzo / compress directives.
	Compression string
	// MTU from tun-mtu, MSSFix from mssfix; 0 when absent.
	MTU    int
	MSSFix int
}

func normalizeVpnGateNetwork(proto string) (string, bool) {
	switch strings.ToLower(proto) {
	case "udp", "udp4", "udp6", "tcp", "tcp4", "tcp6":
		return strings.ToLower(proto), true
	case "udp-client":
		return "udp", true
	case "tcp-client":
		return "tcp", true
	}
	return "", false
}

// parseVpnGateOpenVPN reads a client configuration: the first remote,
// proto/port, cipher/auth/data-ciphers, auth-user-pass, key-direction,
// and the inline <ca>/<cert>/<key>/<tls-auth>/<tls-crypt> blocks. Comment
// lines (# or ;) never enable anything. A config without a remote or
// without a CA is an error: the endpoint could not be built from it.
func parseVpnGateOpenVPN(config string) (*vpnGateOpenVPN, error) {
	parsed := &vpnGateOpenVPN{Network: "udp", Port: 1194}
	protoSet := false
	remotePortSet := false
	var block string
	var blockLines []string
	flushBlock := func() {
		text := strings.TrimSpace(strings.Join(blockLines, "\n"))
		switch block {
		case "ca":
			parsed.CA = text
		case "cert":
			parsed.ClientCertificate = text
		case "key":
			parsed.ClientKey = text
		case "tls-auth":
			parsed.ControlWrapType = "tls_auth"
			parsed.ControlWrapKey = text
		case "tls-crypt":
			parsed.ControlWrapType = "tls_crypt"
			parsed.ControlWrapKey = text
		case "tls-crypt-v2":
			parsed.ControlWrapType = "tls_crypt_v2"
			parsed.ControlWrapKey = text
		}
		block, blockLines = "", nil
	}

	for _, line := range strings.Split(config, "\n") {
		trimmed := strings.TrimSpace(line)
		if block != "" {
			if trimmed == "</"+block+">" {
				flushBlock()
			} else {
				blockLines = append(blockLines, strings.TrimRight(line, "\r"))
			}
			continue
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if strings.HasPrefix(trimmed, "<") && strings.HasSuffix(trimmed, ">") && !strings.HasPrefix(trimmed, "</") {
			block = strings.ToLower(trimmed[1 : len(trimmed)-1])
			blockLines = nil
			continue
		}
		fields := strings.Fields(trimmed)
		directive := strings.ToLower(fields[0])
		args := fields[1:]
		for i := range args {
			args[i] = strings.Trim(args[i], `"'`)
		}
		switch directive {
		case "remote":
			if parsed.Server != "" || len(args) == 0 {
				continue // first remote wins; the endpoint takes one server
			}
			parsed.Server = args[0]
			if len(args) > 1 {
				if port, err := strconv.Atoi(args[1]); err == nil {
					parsed.Port = port
					remotePortSet = true
				}
			}
			if len(args) > 2 {
				if network, ok := normalizeVpnGateNetwork(args[2]); ok {
					parsed.Network = network
					protoSet = true
				}
			}
		case "proto":
			if len(args) > 0 && !protoSet {
				if network, ok := normalizeVpnGateNetwork(args[0]); ok {
					parsed.Network = network
					protoSet = true
				}
			}
		case "port":
			// A port directive supplies the port when the remote line
			// carries none, wherever in the file it sits.
			if len(args) > 0 && !remotePortSet {
				if port, err := strconv.Atoi(args[0]); err == nil {
					parsed.Port = port
				}
			}
		case "cipher":
			if len(args) > 0 {
				parsed.Cipher = strings.ToUpper(args[0])
			}
		case "auth":
			if len(args) > 0 {
				parsed.Auth = strings.ToUpper(args[0])
			}
		case "data-ciphers":
			if len(args) > 0 {
				for _, cipher := range strings.Split(args[0], ":") {
					if cipher = strings.ToUpper(strings.TrimSpace(cipher)); cipher != "" {
						parsed.DataCiphers = append(parsed.DataCiphers, cipher)
					}
				}
			}
		case "data-ciphers-fallback":
			if len(args) > 0 {
				parsed.DataCiphersFallback = strings.ToUpper(args[0])
			}
		case "auth-user-pass":
			parsed.AuthUserPass = true
		case "key-direction":
			if len(args) > 0 {
				parsed.ControlWrapDirection = vpnGateKeyDirection(args[0])
			}
		case "remote-cert-tls":
			if len(args) > 0 {
				parsed.RemoteCertTLS = strings.ToLower(args[0])
			}
		case "verify-x509-name":
			if len(args) > 0 {
				parsed.VerifyX509Name = args[0]
			}
			if len(args) > 1 {
				parsed.VerifyX509NameType = strings.ToLower(args[1])
			}
		case "comp-lzo":
			// Legacy spelling: bare comp-lzo means yes.
			parsed.Compression = "yes"
			if len(args) > 0 {
				parsed.Compression = strings.ToLower(args[0])
			}
		case "compress":
			parsed.Compression = "stub"
			if len(args) > 0 {
				parsed.Compression = strings.ToLower(args[0])
			}
		case "tun-mtu":
			if len(args) > 0 {
				if mtu, err := strconv.Atoi(args[0]); err == nil {
					parsed.MTU = mtu
				}
			}
		case "mssfix":
			if len(args) > 0 {
				if mss, err := strconv.Atoi(args[0]); err == nil {
					parsed.MSSFix = mss
				}
			}
		case "tls-auth":
			// Directive form: tls-auth [file] [direction]. The key itself
			// arrives in the inline block; this only contributes the
			// direction when one is written here.
			for _, arg := range args {
				if direction := vpnGateKeyDirection(arg); direction != "" && parsed.ControlWrapDirection == "" {
					parsed.ControlWrapDirection = direction
				}
			}
		}
	}
	if block != "" {
		flushBlock()
	}
	if parsed.Server == "" {
		return nil, common.NewError("OpenVPN config has no remote")
	}
	if parsed.Port < 1 || parsed.Port > 65535 {
		return nil, common.NewErrorf("OpenVPN config remote port %d out of range", parsed.Port)
	}
	if parsed.CA == "" {
		return nil, common.NewError("OpenVPN config has no inline <ca>")
	}
	return parsed, nil
}

// vpnGateKeyDirection maps OpenVPN's numeric key-direction to the core's
// enum: 1 is the client side (what a client config writes), 0 the server.
func vpnGateKeyDirection(value string) string {
	switch strings.ToLower(value) {
	case "1", "client":
		return "client"
	case "0", "server":
		return "server"
	}
	return ""
}

// --- object generation ------------------------------------------------------

// vpnGateDataCiphers is the offered data-cipher list. VPN Gate servers
// negotiate AES-128-CBC (their configs say data-ciphers AES-128-CBC), so
// CBC must be offered explicitly or negotiation has nothing in common;
// the GCM ciphers ahead of it are for servers that support them. Any
// cipher the node's own config names -- its data-ciphers list and its
// legacy cipher directive -- that is not already listed is appended, so
// a server with an unusual list still finds a match.
func vpnGateDataCiphers(configured []string, legacyCipher string) []string {
	ciphers := []string{"AES-256-GCM", "AES-128-GCM", "AES-128-CBC"}
	for _, cipher := range append(append([]string{}, configured...), legacyCipher) {
		if cipher == "" {
			continue
		}
		found := false
		for _, existing := range ciphers {
			if existing == cipher {
				found = true
				break
			}
		}
		if !found {
			ciphers = append(ciphers, cipher)
		}
	}
	return ciphers
}

// vpnGateEndpoint builds the managed openvpn-client endpoint for a
// selected node, detouring through warp-free so the OpenVPN connection
// itself leaves via WARP and only the tunnelled traffic exits at the
// volunteer server. Ext carries the managed marker refresh uses to tell
// its own endpoints from an operator's.
func vpnGateEndpoint(node model.VpnGateNode) (*model.Endpoint, error) {
	parsed, err := parseVpnGateOpenVPN(node.OpenVPNConfig)
	if err != nil {
		return nil, common.NewErrorf("node %s: %v", node.Hostname, err)
	}
	cipher := parsed.Cipher
	if cipher == "" {
		cipher = "AES-128-CBC"
	}
	auth := parsed.Auth
	if auth == "" {
		auth = "SHA1"
	}
	// The config's legacy cipher directive is not emitted as the
	// endpoint's cipher field: the core accepts cipher only in
	// static_key mode and refuses it in TLS mode ("use data_ciphers or
	// data_ciphers_fallback"), which CheckConfig verifies in the tests.
	// It maps to data_ciphers (offered) and, absent an explicit
	// data-ciphers-fallback, to the fallback a pre-NCP server would
	// use -- for VPN Gate both are AES-128-CBC.
	fallback := parsed.DataCiphersFallback
	if fallback == "" {
		fallback = cipher
	}
	tlsOptions := map[string]interface{}{
		"certificate": parsed.CA,
	}
	if parsed.RemoteCertTLS == "server" || parsed.RemoteCertTLS == "client" {
		tlsOptions["remote_certificate_tls"] = parsed.RemoteCertTLS
	}
	if parsed.VerifyX509Name != "" {
		tlsOptions["server_name"] = parsed.VerifyX509Name
		switch parsed.VerifyX509NameType {
		case "name", "name-prefix", "name-suffix", "subject":
			tlsOptions["server_name_type"] = parsed.VerifyX509NameType
		}
	}
	if parsed.ClientCertificate != "" {
		tlsOptions["client_certificate"] = parsed.ClientCertificate
	}
	if parsed.ClientKey != "" {
		tlsOptions["client_key"] = parsed.ClientKey
	}
	if parsed.ControlWrapType != "" && parsed.ControlWrapKey != "" {
		controlWrap := map[string]interface{}{
			"type": parsed.ControlWrapType,
			"key":  parsed.ControlWrapKey,
		}
		if parsed.ControlWrapDirection != "" {
			controlWrap["direction"] = parsed.ControlWrapDirection
		}
		tlsOptions["control_wrap"] = controlWrap
	}
	// The OpenVPN connection itself rides inside the WARP tunnel
	// (WireGuard/MASQUE overhead on top of the volunteer link), so a
	// full-size tun MTU fragments or black-holes large packets: small
	// requests (generate_204, the exit-IP echo) succeed while real
	// browsing stalls. Cap the tunnel MTU at 1400 whatever the config
	// says (a smaller configured MTU is kept), and ignore a pushed
	// tun-mtu below: the kernel applies pushed options over the local
	// MTU, and VPN Gate servers commonly push 1500, which silently
	// undid the local cap.
	mtu := parsed.MTU
	if mtu <= 0 || mtu > 1400 {
		mtu = 1400
	}
	options := map[string]interface{}{
		"mtu":           mtu,
		"mss_fix":       1360,
		"ping_interval": "10s",
		"ping_restart":  "60s",
		// Without auth_retry the kernel defaults to "none": the first
		// AUTH_FAILED -- a full or restarting volunteer server answers
		// that transiently -- is terminal, the supervisor stops, and
		// the endpoint answers every later dial with "endpoint is not
		// ready yet" until the core restarts. nointeract retries the
		// same public credentials with the supervisor's backoff.
		"auth_retry": "nointeract",
		"pull_filters": []map[string]string{
			{"action": "ignore", "text": "tun-mtu"},
		},
		"detour":                FreeNodeTag,
		"server":                parsed.Server,
		"server_port":           parsed.Port,
		"network":               parsed.Network,
		"data_ciphers":          vpnGateDataCiphers(parsed.DataCiphers, cipher),
		"data_ciphers_fallback": fallback,
		"auth":                  auth,
		"tls":                   tlsOptions,
	}
	// VPN Gate's public standard credentials, published on vpngate.net
	// for every server: username "vpn", password "vpn". The published
	// configs comment auth-user-pass out, but many volunteer servers
	// still require the login on top of the shared client certificate
	// and answer AUTH_FAILED without it, so always send them; servers
	// that do not ask ignore the extra credentials.
	_ = parsed.AuthUserPass
	options["username"] = "vpn"
	options["password"] = "vpn"
	switch parsed.Compression {
	case "yes", "adaptive":
		options["compression_lzo"] = parsed.Compression
	case "lz4", "lz4-v2", "stub", "stub-v2":
		options["compression"] = parsed.Compression
	}
	rawOptions, err := json.Marshal(options)
	if err != nil {
		return nil, err
	}
	ext, err := json.Marshal(map[string]string{"managed": "vpngate"})
	if err != nil {
		return nil, err
	}
	return &model.Endpoint{
		Type:    "openvpn-client",
		Tag:     node.Tag,
		Options: rawOptions,
		Ext:     ext,
	}, nil
}

// vpnGateExitOutbound builds the exit-vpngate group: a urltest over the
// selected endpoint tags, or block when there are none -- fail-closed,
// never a direct fallback.
func vpnGateExitOutbound(tags []string) (*model.Outbound, error) {
	return vpnGateExitOutboundMode(tags, false)
}

// vpnGateExitOutboundMode is vpnGateExitOutbound with the manual form: a
// selector whose only member (and default) is the pinned node's endpoint,
// so the exit cannot drift to another node the way a urltest group would.
// No tags is block in both modes -- in manual that is the pinned node
// having left the pool, and it stays block until the operator acts.
func vpnGateExitOutboundMode(tags []string, manual bool) (*model.Outbound, error) {
	if len(tags) == 0 {
		return &model.Outbound{
			Type:    "block",
			Tag:     VpnGateExitTag,
			Options: json.RawMessage(`{}`),
		}, nil
	}
	if manual {
		options, err := json.Marshal(map[string]interface{}{
			"outbounds": tags,
			"default":   tags[0],
		})
		if err != nil {
			return nil, err
		}
		return &model.Outbound{
			Type:    "selector",
			Tag:     VpnGateExitTag,
			Options: options,
		}, nil
	}
	options, err := json.Marshal(map[string]interface{}{
		"outbounds": tags,
		"url":       "https://www.gstatic.com/generate_204",
		// One minute, not three: a member whose tunnel dropped keeps
		// receiving routed traffic (and failing it) until the next
		// urltest round demotes it, so the interval is how long a dead
		// volunteer server can black-hole the exit in auto mode.
		"interval": "1m",
	})
	if err != nil {
		return nil, err
	}
	return &model.Outbound{
		Type:    "urltest",
		Tag:     VpnGateExitTag,
		Options: options,
	}, nil
}

// vpnGateManagedEndpoint reports whether an endpoint row is one refresh
// materialised for the exit-vpngate group: an openvpn-client carrying the
// managed marker, or (for rows written before the marker, or edited to
// drop it) an openvpn-client under the vpngate- tag prefix. The marker is
// read first so a per-client endpoint (managed "vpngate-client", see
// service/client_exit.go), whose tag also carries the prefix, is not
// mistaken for a group endpoint and deleted or counted as one. Anything
// else holding a tag refresh wants is a foreign object and is refused,
// never overwritten.
func vpnGateManagedEndpoint(endpoint model.Endpoint) bool {
	if endpoint.Type != "openvpn-client" {
		return false
	}
	if marker := vpnGateManagedMarker(endpoint); marker != "" {
		return marker == "vpngate"
	}
	return strings.HasPrefix(endpoint.Tag, vpnGateTagPrefix)
}

// vpnGateUserManagedEndpoint reports whether an endpoint row is one a
// per-client exit materialised for a single referenced pool node.
func vpnGateUserManagedEndpoint(endpoint model.Endpoint) bool {
	return endpoint.Type == "openvpn-client" && vpnGateManagedMarker(endpoint) == "vpngate-client"
}

func vpnGateManagedMarker(endpoint model.Endpoint) string {
	var ext struct {
		Managed string `json:"managed"`
	}
	if len(endpoint.Ext) > 0 && json.Unmarshal(endpoint.Ext, &ext) == nil {
		return ext.Managed
	}
	return ""
}

// normalizeVpnGateJSON renders stored JSON canonically (map keys sorted
// by encoding/json) so an options object compares equal to the same
// object written with a different key order or spacing.
func normalizeVpnGateJSON(raw json.RawMessage) string {
	if len(raw) == 0 {
		return "{}"
	}
	var value interface{}
	if err := json.Unmarshal(raw, &value); err != nil {
		return string(raw)
	}
	normalized, err := json.Marshal(value)
	if err != nil {
		return string(raw)
	}
	return string(normalized)
}

// vpnGateMaterializationUnchanged reports whether the stored managed
// endpoints -- the group's and the per-client ones, which refresh
// materialises together -- and the exit group already are exactly the
// desired ones.
func vpnGateMaterializationUnchanged(endpoints []model.Endpoint, exitOutbound *model.Outbound, desired []*model.Endpoint, group *model.Outbound) bool {
	if exitOutbound == nil || exitOutbound.Type != group.Type ||
		normalizeVpnGateJSON(exitOutbound.Options) != normalizeVpnGateJSON(group.Options) {
		return false
	}
	stored := map[string]model.Endpoint{}
	for _, endpoint := range endpoints {
		if vpnGateManagedEndpoint(endpoint) || vpnGateUserManagedEndpoint(endpoint) {
			stored[endpoint.Tag] = endpoint
		}
	}
	if len(stored) != len(desired) {
		return false
	}
	for _, endpoint := range desired {
		existing, ok := stored[endpoint.Tag]
		if !ok || existing.Type != endpoint.Type ||
			normalizeVpnGateJSON(existing.Options) != normalizeVpnGateJSON(endpoint.Options) ||
			normalizeVpnGateJSON(existing.Ext) != normalizeVpnGateJSON(endpoint.Ext) {
			return false
		}
	}
	return true
}

// --- refresh and materialisation --------------------------------------------

// RefreshVpnGate fetches the list, replaces the pool, and re-materialises
// the managed endpoints and the exit-vpngate group in one transaction,
// then restarts the core when the stored objects changed. Manual and
// scheduled refreshes share this path; a concurrent refresh is refused.
//
// The pool is always stored on a successful fetch, even when the exit
// cannot be materialised -- disabled, or warp-free not configured yet
// (the endpoints' detour would name a missing tag and the core would not
// start). In those cases the old managed endpoints are removed and an
// existing exit-vpngate group is set to block, so traffic routed there
// fails closed instead of leaving directly; the status note says which
// case it is. A fetch/parse failure changes nothing but last_error.
func (s *VpnGateService) RefreshVpnGate(ctx context.Context) (*VpnGatePoolStatus, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	// A running batch probe holds temporary endpoints in the core this
	// refresh is about to restart, against targets from the old pool:
	// cancel it (and wait for its cleanup) rather than letting the two
	// overlap. The probe schedule starts a fresh run when next due.
	cancelVpnGateProbeAndWait(10 * time.Second)
	if !vpnGateRefreshMu.TryLock() {
		return nil, common.NewError("a VPN Gate refresh is already in progress")
	}
	vpnGateRefreshActive.Store(true)
	defer func() {
		vpnGateRefreshActive.Store(false)
		vpnGateRefreshMu.Unlock()
	}()

	cfg, err := s.GetVpnGateConfig()
	if err != nil {
		return nil, err
	}
	sel, err := getVpnGateSelection(database.GetDB())
	if err != nil {
		return nil, err
	}
	body, err := vpnGateFetch(ctx)
	if err == nil {
		var nodes []model.VpnGateNode
		nodes, err = parseVpnGateList(body, time.Now().Unix())
		if err == nil {
			applyVpnGateSelectionMode(nodes, cfg, sel)
			var changed bool
			changed, err = s.storeVpnGatePool(nodes, cfg, sel, true)
			if err == nil {
				MarkUpdated()
				if changed {
					if restartErr := s.restartAfterVpnGate(); restartErr != nil {
						// The objects are stored; the running core still
						// has the old exit until the next start. Record
						// it where the status shows it.
						err = common.NewErrorf("pool stored but core restart failed: %v", restartErr)
						s.recordVpnGateError(err)
					}
				}
				// Pins whose node just left the pool are dead exits:
				// with auto_failover on, move each to the best usable
				// same-country node the probe cache knows; without a
				// candidate they stay offline and fail closed, with
				// the alert recorded. Caller holds vpnGateRefreshMu.
				failoverOfflineVpnGatePinsLocked(cfg)
				status, statusErr := s.GetVpnGatePool()
				if statusErr != nil {
					return nil, statusErr
				}
				return status, err
			}
		}
	}
	// Fetch, parse or store failed: the previous pool and endpoints stand.
	s.recordVpnGateError(err)
	status, statusErr := s.GetVpnGatePool()
	if statusErr != nil {
		return nil, err
	}
	return status, err
}

// SetVpnGateSelection stores the exit selection and re-materialises the
// group from the pool already stored, without fetching the list: auto
// restores the ranked urltest group, manual pins the one node named by
// nodeID (a pool row's stable id, as getVpnGatePool reports it). A manual
// pick must be in the current pool -- pinning a node that is not there
// would only ever fail closed -- but a pick that later leaves the pool on
// refresh, or is judged dead by the health monitor, is replaced by the
// best usable node of the same country when auto_failover is on (and
// recorded as a switch); with no same-country candidate, or auto_failover
// off, it is kept with the group block, failing closed, until the
// operator acts here.
func (s *VpnGateService) SetVpnGateSelection(mode, nodeID string) (*VpnGatePoolStatus, error) {
	if mode != "auto" && mode != "manual" {
		return nil, common.NewErrorf("unknown selection mode %q: want auto or manual", mode)
	}
	if mode == "manual" && strings.TrimSpace(nodeID) == "" {
		return nil, common.NewError("manual selection requires node_id")
	}
	cancelVpnGateProbeAndWait(10 * time.Second)
	if !vpnGateRefreshMu.TryLock() {
		return nil, common.NewError("a VPN Gate refresh is already in progress")
	}
	vpnGateRefreshActive.Store(true)
	defer func() {
		vpnGateRefreshActive.Store(false)
		vpnGateRefreshMu.Unlock()
	}()

	cfg, err := s.GetVpnGateConfig()
	if err != nil {
		return nil, err
	}
	var nodes []model.VpnGateNode
	if err := database.GetDB().Find(&nodes).Error; err != nil {
		return nil, err
	}
	sel := &vpnGateSelection{}
	if mode == "manual" {
		sel.Manual = true
		sel.NodeID = strings.TrimSpace(nodeID)
		found := false
		for _, node := range nodes {
			if vpnGateNodeID(node) == sel.NodeID {
				sel.IP = node.IP
				sel.Country = node.CountryShort
				found = true
				break
			}
		}
		if !found {
			return nil, common.NewErrorf("node %q is not in the current pool; refresh the pool and pick from it", sel.NodeID)
		}
	}
	applyVpnGateSelectionMode(nodes, cfg, sel)
	changed, err := s.storeVpnGatePool(nodes, cfg, sel, false)
	if err != nil {
		return nil, err
	}
	// The operator just chose: any dead-pick alert from before is moot.
	setVpnGateSelectionAlert("")
	MarkUpdated()
	if changed {
		if restartErr := s.restartAfterVpnGate(); restartErr != nil {
			status, statusErr := s.GetVpnGatePool()
			if statusErr != nil {
				return nil, statusErr
			}
			return status, common.NewErrorf("selection stored but core restart failed: %v", restartErr)
		}
	}
	return s.GetVpnGatePool()
}

// restartAfterVpnGate restarts the core with the objects a refresh just
// stored. Maintenance and a missing core are not errors: the objects are
// stored and apply at the next start, the same save-then-start order the
// rest of the panel uses.
func (s *VpnGateService) restartAfterVpnGate() error {
	if corePtr == nil {
		logger.Warning("vpngate: pool materialised with no core to restart")
		return nil
	}
	if s.inMaintenance() {
		logger.Warning("vpngate: core stopped for maintenance; exit applies when it starts")
		return nil
	}
	// Health probes in flight through the old core will fail for the
	// restart, not for their node: the monitor discards results that
	// land while this is set instead of counting them towards death.
	vpnGateRestartGeneration.Add(1)
	vpnGateRestarting.Store(true)
	err := s.RestartCore()
	vpnGateRestarting.Store(false)
	if err != nil {
		return err
	}
	// Fresh endpoints are handshaking now; wait-and-probe them in the
	// background so health is real by the time the operator looks, and
	// a node that fails terminally starts its rebuild backoff at once.
	prewarmVpnGateHealth()
	return nil
}

func (s *VpnGateService) recordVpnGateError(refreshErr error) {
	if refreshErr == nil {
		return
	}
	logger.Warning("vpngate refresh failed: ", refreshErr)
	err := database.GetDB().Transaction(func(tx *gorm.DB) error {
		return setVpnGateSetting(tx, settingVpnGateLastError, refreshErr.Error())
	})
	if err != nil {
		logger.Warning("vpngate: record refresh error: ", err)
	}
}

// storeVpnGatePool replaces the pool rows and the managed objects in one
// transaction and reports whether the core-facing objects changed (and so
// need a restart). It refuses -- rolling everything back, pool included --
// when a tag it needs is held by a foreign object. The selection record
// is written in the same transaction, so a refused store cannot leave a
// pick persisted that the group does not reflect. isRefresh separates a
// list refresh (updates last_refresh, clears last_error) from a selection
// change re-materialising the pool already stored.
func (s *VpnGateService) storeVpnGatePool(nodes []model.VpnGateNode, cfg *VpnGateConfig, sel *vpnGateSelection, isRefresh bool) (bool, error) {
	selected := selectedVpnGateNodes(nodes)
	newTags := map[string]bool{}
	for _, node := range selected {
		newTags[node.Tag] = true
	}

	changed := false
	err := database.GetDB().Transaction(func(tx *gorm.DB) error {
		// Per-client exits reference individual pool nodes; those nodes
		// materialise alongside the group's, whatever the auto selection
		// (countries/limit) or the manual pick chose, and a referenced
		// node that left the pool materialises nothing -- its clients
		// fail closed (service/client_exit.go). The two sets share the
		// delete-and-recreate below so neither refresh path can delete
		// the other's endpoints.
		userDesired, err := vpnGateUserEndpoints(tx, nodes)
		if err != nil {
			return err
		}
		for _, endpoint := range userDesired {
			newTags[endpoint.Tag] = true
		}
		var endpoints []model.Endpoint
		if err := tx.Find(&endpoints).Error; err != nil {
			return err
		}
		var outbounds []model.Outbound
		if err := tx.Find(&outbounds).Error; err != nil {
			return err
		}
		var exitOutbound *model.Outbound
		for i := range endpoints {
			endpoint := endpoints[i]
			if endpoint.Tag == VpnGateExitTag {
				return common.NewErrorf("tag %s is held by a %s endpoint, not the VPN Gate exit group", VpnGateExitTag, endpoint.Type)
			}
			if newTags[endpoint.Tag] && !vpnGateManagedEndpoint(endpoint) && !vpnGateUserManagedEndpoint(endpoint) {
				return common.NewErrorf("tag %s is held by a %s endpoint, not a managed VPN Gate node; refusing to overwrite it", endpoint.Tag, endpoint.Type)
			}
		}
		for i := range outbounds {
			outbound := outbounds[i]
			if newTags[outbound.Tag] {
				return common.NewErrorf("tag %s is held by a %s outbound, not a managed VPN Gate node; refusing to overwrite it", outbound.Tag, outbound.Type)
			}
			if outbound.Tag == VpnGateExitTag {
				if outbound.Type != "urltest" && outbound.Type != "selector" && outbound.Type != "block" {
					return common.NewErrorf("tag %s is held by a %s outbound, not the VPN Gate exit group; refusing to overwrite it", VpnGateExitTag, outbound.Type)
				}
				exitOutbound = &outbounds[i]
			}
		}

		// Replace the pool wholesale: the list is the source of truth and
		// yesterday's rows describe servers that may be gone.
		if err := tx.Where("id > 0").Delete(&model.VpnGateNode{}).Error; err != nil {
			return err
		}
		if len(nodes) > 0 {
			if err := tx.CreateInBatches(nodes, 100).Error; err != nil {
				return err
			}
		}
		deleteManaged := func() error {
			for i := range endpoints {
				if vpnGateManagedEndpoint(endpoints[i]) || vpnGateUserManagedEndpoint(endpoints[i]) {
					if err := tx.Delete(&endpoints[i]).Error; err != nil {
						return err
					}
					changed = true
				}
			}
			return nil
		}

		warpPresent := vpnGateWarpFreePresent(tx)
		if cfg.Enabled && warpPresent {
			desired := []*model.Endpoint{}
			tags := []string{}
			for _, node := range selected {
				endpoint, err := vpnGateEndpoint(node)
				if err != nil {
					return err
				}
				desired = append(desired, endpoint)
				tags = append(tags, node.Tag)
			}
			// The per-client endpoints join the desired set but never
			// the group: exit-vpngate keeps meaning the auto/manual
			// selection, and a client's node is reached only by that
			// client's generated rule.
			desired = append(desired, userDesired...)
			group, err := vpnGateExitOutboundMode(tags, sel != nil && sel.Manual)
			if err != nil {
				return err
			}
			// A refresh that selects the same nodes with the same
			// configs changes nothing the core runs: keep the stored
			// objects and skip the restart, so the scheduled refresh
			// does not drop every connection through the exit when
			// the list barely moved.
			if vpnGateMaterializationUnchanged(endpoints, exitOutbound, desired, group) {
				// fall through to the bookkeeping settings
			} else {
				if err := deleteManaged(); err != nil {
					return err
				}
				for _, endpoint := range desired {
					if err := tx.Create(endpoint).Error; err != nil {
						return err
					}
				}
				if exitOutbound == nil {
					if err := tx.Create(group).Error; err != nil {
						return err
					}
				} else {
					exitOutbound.Type = group.Type
					exitOutbound.Options = group.Options
					if err := tx.Save(exitOutbound).Error; err != nil {
						return err
					}
				}
				changed = true
			}
		} else if err := deleteManaged(); err != nil {
			return err
		} else if exitOutbound != nil && exitOutbound.Type != "block" {
			// Disabled or waiting for warp-free: the group stays, as
			// block, so rules naming it fail closed. When the group
			// never existed nothing is created -- there is no exit to
			// close yet, and the pool alone is stored.
			exitOutbound.Type = "block"
			exitOutbound.Options = json.RawMessage(`{}`)
			if err := tx.Save(exitOutbound).Error; err != nil {
				return err
			}
			changed = true
		}

		if sel != nil {
			if err := storeVpnGateSelection(tx, sel); err != nil {
				return err
			}
		}
		if !isRefresh {
			return nil
		}
		if err := setVpnGateSetting(tx, settingVpnGateLastRefresh, strconv.FormatInt(time.Now().Unix(), 10)); err != nil {
			return err
		}
		return setVpnGateSetting(tx, settingVpnGateLastError, "")
	})
	return changed, err
}

// vpnGateWarpFreePresent reports whether a free-node object holds the
// warp-free tag. A foreign object holding the tag is not the free node
// (freeNodeModeOf errors), and detouring through it is not what the
// operator configured, so it counts as absent.
func vpnGateWarpFreePresent(db *gorm.DB) bool {
	endpoint, outbound, err := freeNodeObjects(db)
	if err != nil {
		return false
	}
	mode, err := freeNodeModeOf(endpoint, outbound)
	return err == nil && mode != ""
}

// --- status and test --------------------------------------------------------

// GetVpnGatePool reports the configuration, the pool's size and country
// distribution, the selected nodes (metadata only, never their OpenVPN
// configs), the last refresh outcome, and whether the exit is actually
// materialised.
func (s *VpnGateService) GetVpnGatePool() (*VpnGatePoolStatus, error) {
	StartVpnGateHealthMonitor()
	cfg, err := s.GetVpnGateConfig()
	if err != nil {
		return nil, err
	}
	db := database.GetDB()
	var nodes []model.VpnGateNode
	// The config text is the bulk of each row and the status never shows
	// it; leave it in the table.
	err = db.Select("id", "hostname", "ip", "country_long", "country_short",
		"ping", "speed", "sessions", "operator", "score", "class",
		"class_reason", "selected", "tag", "fetched_at").Find(&nodes).Error
	if err != nil {
		return nil, err
	}
	sel, err := getVpnGateSelection(db)
	if err != nil {
		return nil, err
	}
	status := &VpnGatePoolStatus{
		Config:    *cfg,
		Selection: sel.status(nodes),
		Total:     len(nodes),
		Countries: map[string]int{},
		Nodes:     []VpnGateSelectedNode{},
		Selected:  []VpnGateSelectedNode{},
		ExitTag:   VpnGateExitTag,
		ClassNote: vpnGateClassNote,
		Probe:     vpnGateProbeStatus(cfg),
	}
	if sel.Manual {
		status.Selection.LastSwitch = lastVpnGateSwitch(db, "manual", "")
		if alert, ok, err := vpnGateSetting(db, settingVpnGateSelectionAlert); err == nil && ok {
			status.Selection.Alert = alert
		}
	}
	for _, node := range nodes {
		status.Countries[node.CountryShort]++
	}
	// Every node's health: the live registry for a materialised node,
	// else the persisted batch-probe cache (so the whole selected
	// country shows a measured state, across restarts), else unknown.
	var endpoints []model.Endpoint
	if err := db.Find(&endpoints).Error; err != nil {
		return nil, err
	}
	materialisedTags := vpnGateMaterialisedNodeTags(nodes, endpoints)
	probeCache := loadVpnGateProbeCache(db)
	now := time.Now()
	row := func(node model.VpnGateNode) VpnGateSelectedNode {
		id := vpnGateNodeID(node)
		return VpnGateSelectedNode{
			ID:           id,
			Selected:     sel.Manual && id == sel.NodeID,
			Hostname:     node.Hostname,
			IP:           node.IP,
			CountryLong:  node.CountryLong,
			CountryShort: node.CountryShort,
			Ping:         node.Ping,
			Speed:        node.Speed,
			Sessions:     node.Sessions,
			Operator:     node.Operator,
			Score:        node.Score,
			Class:        node.Class,
			ClassReason:  node.ClassReason,
			Tag:          node.Tag,
			Health:       vpnGateNodeHealth(id, materialisedTags[id], probeCache, cfg, now),
		}
	}
	ranked := append([]model.VpnGateNode{}, nodes...)
	sort.Slice(ranked, func(i, j int) bool { return vpnGateLess(ranked[i], ranked[j]) })
	for _, node := range ranked {
		status.Nodes = append(status.Nodes, row(node))
	}
	selected := selectedVpnGateNodes(nodes)
	for _, node := range selected {
		status.Selected = append(status.Selected, row(node))
	}
	if value, ok, err := vpnGateSetting(db, settingVpnGateLastRefresh); err != nil {
		return nil, err
	} else if ok {
		status.LastRefresh, _ = strconv.ParseInt(value, 10, 64)
	}
	if value, ok, err := vpnGateSetting(db, settingVpnGateLastError); err != nil {
		return nil, err
	} else if ok {
		status.LastError = value
	}
	status.WarpFreePresent = vpnGateWarpFreePresent(db)

	var exitOutbound model.Outbound
	exitExists := false
	if err := db.Where("tag = ?", VpnGateExitTag).Limit(1).Find(&exitOutbound).Error; err != nil {
		return nil, err
	} else if exitOutbound.Tag == VpnGateExitTag {
		exitExists = true
	}
	managed := 0
	for _, endpoint := range endpoints {
		if vpnGateManagedEndpoint(endpoint) {
			managed++
		}
	}
	groupType := "urltest"
	if sel.Manual {
		groupType = "selector"
	}
	status.Materialized = cfg.Enabled && status.WarpFreePresent && exitExists &&
		((len(selected) == 0 && exitOutbound.Type == "block") ||
			(len(selected) > 0 && exitOutbound.Type == groupType && managed == len(selected)))

	var notes []string
	if !cfg.Enabled {
		notes = append(notes, "VPN Gate pool is disabled; the pool is stored but the exit is not materialised")
	} else if !status.WarpFreePresent {
		notes = append(notes, "waiting for warp-free: configure the free node first; the pool is stored but no endpoints are materialised")
	}
	if sel.Manual && !status.Selection.Online {
		reason := "no usable same-country node to fail over to"
		if !cfg.AutoFailover {
			reason = "auto_failover is off"
		}
		notes = append(notes, "manual selection "+sel.NodeID+" is no longer in the pool; exit-vpngate is block (fail-closed), "+reason+" -- pick another node or return to auto")
	} else if sel.Manual && status.Selection.Alert != "" {
		notes = append(notes, "manual selection "+sel.NodeID+" is dead and was not replaced: "+status.Selection.Alert)
	} else if sel.Manual {
		notes = append(notes, "manual selection: exit-vpngate is pinned to "+sel.NodeID)
	} else if cfg.Enabled && status.WarpFreePresent && len(selected) == 0 {
		notes = append(notes, "no nodes selected; exit-vpngate is block (fail-closed)")
	}
	if s.inMaintenance() && cfg.Enabled && status.WarpFreePresent && len(selected) > 0 {
		notes = append(notes, "core is stopped for maintenance; the exit applies when it starts")
	}
	status.Note = strings.Join(notes, "; ")

	vpnGateTestMu.Lock()
	if vpnGateLastTest != nil {
		last := *vpnGateLastTest
		status.LastTest = &last
	}
	vpnGateTestMu.Unlock()
	return status, nil
}

// TestVpnGate measures the exit group as the running core sees it: it
// waits for a selected node's tunnel to finish handshaking (bounded by
// vpnGateReadyWait, cancellable through ctx), then dials through
// exit-vpngate for the real exit IP. It never surfaces the kernel's
// "endpoint is not ready yet" and never calls the exit usable on
// handshake alone. A failed test is a result, not an error; only a
// missing exit group is an error.
func (s *VpnGateService) TestVpnGate(ctx context.Context) (*VpnGateTest, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var exitOutbound model.Outbound
	if err := database.GetDB().Where("tag = ?", VpnGateExitTag).Limit(1).Find(&exitOutbound).Error; err != nil {
		return nil, err
	}
	if exitOutbound.Tag != VpnGateExitTag {
		return nil, common.NewError("no VPN Gate exit group yet; enable the pool, configure warp-free and refresh first")
	}
	test := &VpnGateTest{TestedAt: time.Now(), Category: VpnGateTestError}
	probe := vpnGateCore()
	switch {
	case probe == nil || !probe.IsRunning():
		test.Error = "core not running"
	case exitOutbound.Type == "block":
		test.Error = "no VPN Gate node is selected; the exit is block (fail-closed)"
	default:
		status, err := s.GetVpnGatePool()
		if err != nil {
			return nil, err
		}
		if waitErr := waitAnyVpnGateReady(ctx, status.Selected); waitErr != nil {
			test.Category = waitErr.category
			test.Error = waitErr.message
			break
		}
		exit := probe.CheckExitIPContext(ctx, VpnGateExitTag, vpnGateProbeTimeout)
		test.ExitIP = exit.IP
		test.DelayMs = exit.Delay
		test.LatencyMs = int(exit.Delay)
		if exit.OK {
			test.OK = true
			test.Category = VpnGateTestOK
		} else {
			test.Category = classifyVpnGateFailure(exit.Error)
			test.Error = exit.Error
		}
	}
	vpnGateTestMu.Lock()
	stored := *test
	vpnGateLastTest = &stored
	vpnGateTestMu.Unlock()
	return test, nil
}

type vpnGateWaitFailure struct {
	category string
	message  string
}

// waitAnyVpnGateReady waits until one selected node's tunnel is ready.
// All-terminal reports the first terminal reason as auth_failed (or its
// classified category); a wait that expires with nodes still connecting
// is a timeout, not a dead node: the supervisor keeps retrying.
func waitAnyVpnGateReady(ctx context.Context, selected []VpnGateSelectedNode) *vpnGateWaitFailure {
	probe := vpnGateCore()
	if probe == nil || len(selected) == 0 {
		return &vpnGateWaitFailure{VpnGateTestError, "no selected VPN Gate node to wait for"}
	}
	type outcome struct {
		status core.EndpointStatus
		err    error
	}
	outcomes := make(chan outcome, len(selected))
	waitCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	for _, node := range selected {
		go func(tag string) {
			status, err := probe.WaitEndpointReady(waitCtx, tag, vpnGateReadyWait)
			outcomes <- outcome{status, err}
		}(node.Tag)
	}
	var terminal *core.EndpointTerminalError
	timedOut := false
	for range selected {
		outcome := <-outcomes
		if outcome.err == nil && outcome.status.Ready() {
			return nil
		}
		var term *core.EndpointTerminalError
		switch {
		case errors.As(outcome.err, &term):
			if terminal == nil {
				terminal = term
			}
		case errors.Is(outcome.err, core.ErrEndpointWaitTimeout):
			timedOut = true
		}
	}
	if ctx.Err() != nil {
		return &vpnGateWaitFailure{VpnGateTestError, ctx.Err().Error()}
	}
	if timedOut {
		return &vpnGateWaitFailure{VpnGateTestTimeout,
			"still connecting after " + vpnGateReadyWait.String() +
				" (handshake/authentication not completing; the node may be down, full, or refusing the login)"}
	}
	if terminal != nil {
		category := classifyVpnGateFailure(terminal.Reason)
		if category == VpnGateTestError {
			category = VpnGateTestAuthFailed
		}
		return &vpnGateWaitFailure{category, terminal.Reason}
	}
	return &vpnGateWaitFailure{VpnGateTestError, "no selected endpoint is in the running core; refresh the pool"}
}

// VpnGateNodeTest is one selected node's real dial result. The pool
// table's ping column is the official list's value measured by VPN Gate,
// not by this server, so a node can show a fine ping and still refuse
// the OpenVPN handshake through WARP; this test waits for the node's
// tunnel, dials through its own endpoint tag and reports the exit IP it
// actually reaches, classified ok/timeout/auth_failed/unreachable/error.
type VpnGateNodeTest struct {
	ID        string `json:"id"`
	Tag       string `json:"tag"`
	OK        bool   `json:"ok"`
	Category  string `json:"category"`
	ExitIP    string `json:"exit_ip"`
	DelayMs   uint16 `json:"delay_ms,omitempty"`
	LatencyMs int    `json:"latency_ms"`
	Error     string `json:"error"`
}

// VpnGateNodeSelector names one pool node for a single-node test, by
// any of the identities a pool row carries. All empty = every
// selected node (the original testVpnGateNodes behaviour).
type VpnGateNodeSelector struct {
	NodeID   string
	Tag      string
	Hostname string
	IP       string
}

func (sel VpnGateNodeSelector) empty() bool {
	return strings.TrimSpace(sel.NodeID) == "" && strings.TrimSpace(sel.Tag) == "" &&
		strings.TrimSpace(sel.Hostname) == "" && strings.TrimSpace(sel.IP) == ""
}

// matches reports whether node is the one the selector names. Every
// field the selector carries must agree, so a stale row (same
// hostname, new IP) does not silently test a different node.
func (sel VpnGateNodeSelector) matches(node model.VpnGateNode) bool {
	if id := strings.TrimSpace(sel.NodeID); id != "" && !strings.EqualFold(id, vpnGateNodeID(node)) {
		return false
	}
	if tag := strings.TrimSpace(sel.Tag); tag != "" && tag != node.Tag {
		return false
	}
	if host := strings.TrimSpace(sel.Hostname); host != "" && !strings.EqualFold(host, node.Hostname) {
		return false
	}
	if ip := strings.TrimSpace(sel.IP); ip != "" && ip != node.IP {
		return false
	}
	return true
}

// TestVpnGateNodes tests every selected node in parallel -- or, when
// selector names one pool node, just that node: a materialised node
// through its own endpoint, any other through a temporary probe
// endpoint (the batch probe's construction, result persisted to the
// probe cache), so a row button really dials the row it sits on
// instead of the selected set. Each test waits for the tunnel (up to
// vpnGateReadyWait, cancellable through ctx), then dials for the real
// exit IP. A failed node is a result, not an error; only a missing
// pool or an unknown selector is an error.
func (s *VpnGateService) TestVpnGateNodes(ctx context.Context, selector VpnGateNodeSelector) ([]VpnGateNodeTest, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !selector.empty() {
		return s.testVpnGateSingleNode(ctx, selector)
	}
	status, err := s.GetVpnGatePool()
	if err != nil {
		return nil, err
	}
	results := make([]VpnGateNodeTest, len(status.Selected))
	var wg sync.WaitGroup
	for i, node := range status.Selected {
		wg.Add(1)
		go func(i int, node VpnGateSelectedNode) {
			defer wg.Done()
			results[i] = testVpnGateNode(ctx, node)
		}(i, node)
	}
	wg.Wait()
	return results, nil
}
