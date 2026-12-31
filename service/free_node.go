// Free-node (WARP) backend: one panel-managed egress, tag "warp-free", in
// one of four modes -- WireGuard, AmneziaWG, MASQUE over HTTP/3, MASQUE over
// HTTP/2 -- all registered against Cloudflare's free WARP service by the
// extended core itself.
//
// The AmneziaWG junk-parameter distribution (Jc 3-6, Jmin 40-89,
// Jmax Jmin+50..250) and its validation bounds (Jc <= 128, Jmin/Jmax <= 1280,
// Jmin <= Jmax) are ported from s-ui-x-extended's service/awg_obfuscation.go
// (GenerateAmneziaParams / validateAmneziaObfuscation), GPL-3.0, the same
// licence as this panel. On a warp endpoint the kernel's WARPAmnezia schema
// carries only jc/jmin/jmax/i1-i5 plus timing fields (option/warp.go in
// sing-box-extended); s1-s4/h1-h4/header_protection_key exist only on
// wireguard endpoints and are not generated here.
//
// How registration works, per the extended core: the warp endpoint
// (protocol/warp/endpoint.go) and masque outbound
// (protocol/masque/outbound.go) register a Cloudflare account on start when
// no profile is saved in the cache file, and save the profile back through
// it. The panel persists those profiles in core/profile_store.go. So this
// service never talks to Cloudflare itself: registering is ensuring the
// mode object exists, dropping any saved profile, and restarting the core;
// the profile appearing in the store is the proof it worked. The legacy
// panel-side registration in warp.go stays for the old "warp" endpoint type
// and is not used here.
package service

import (
	"crypto/rand"
	"encoding/json"
	"math/big"
	"sync"
	"time"

	"github.com/alireza0/s-ui/core"
	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
	"github.com/alireza0/s-ui/logger"
	"github.com/alireza0/s-ui/util/common"

	"gorm.io/gorm"
)

// FreeNodeTag is the fixed tag of the free-node endpoint/outbound. Route
// rules and other outbounds' detours name it, so it is the same in every
// mode: switching mode replaces the object behind the tag, not the tag.
const FreeNodeTag = "warp-free"

// freeNodeEndpointType is the stored panel type of the wg/awg endpoint; it
// marshals to the sing-box type "warp" (database/model/endpoints.go). The
// masque modes are an outbound of type "masque".
const freeNodeEndpointType = "warp-free"
const freeNodeOutboundType = "masque"

// FreeNodeMode is one of the four free-node modes.
type FreeNodeMode string

const (
	FreeNodeWG       FreeNodeMode = "wg"
	FreeNodeAWG      FreeNodeMode = "awg"
	FreeNodeMasqueH3 FreeNodeMode = "masque-h3"
	FreeNodeMasqueH2 FreeNodeMode = "masque-h2"
)

func ParseFreeNodeMode(mode string) (FreeNodeMode, error) {
	switch FreeNodeMode(mode) {
	case FreeNodeWG, FreeNodeAWG, FreeNodeMasqueH3, FreeNodeMasqueH2:
		return FreeNodeMode(mode), nil
	default:
		return "", common.NewErrorf("unknown free node mode: %s (want wg, awg, masque-h3 or masque-h2)", mode)
	}
}

// profileKind is the profile store kind the mode registers into.
func (m FreeNodeMode) profileKind() core.ProfileKind {
	if m == FreeNodeMasqueH3 || m == FreeNodeMasqueH2 {
		return core.ProfileMASQUE
	}
	return core.ProfileWARP
}

func (m FreeNodeMode) isEndpoint() bool {
	return m == FreeNodeWG || m == FreeNodeAWG
}

// FreeNodeProfile is the summary of a saved registration profile that is
// safe to show: addresses and endpoint, never the private key, access token
// or license key the profile also holds.
type FreeNodeProfile struct {
	Kind      string    `json:"kind"`
	DeviceID  string    `json:"device_id,omitempty"` // masque only; the warp profile stores none
	IPv4      string    `json:"ipv4,omitempty"`
	IPv6      string    `json:"ipv6,omitempty"`
	Endpoint  string    `json:"endpoint,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// FreeNodeTest is the last testFreeNode result, kept in memory only: it
// describes the running core, and a panel restart should not resurrect a
// stale exit IP as if it were current.
type FreeNodeTest struct {
	OK       bool      `json:"ok"`
	ExitIP   string    `json:"exit_ip,omitempty"`
	DelayMs  uint16    `json:"delay_ms,omitempty"`
	Error    string    `json:"error,omitempty"`
	TestedAt time.Time `json:"tested_at"`
}

// FreeNodeStatus is what getFreeNode returns.
type FreeNodeStatus struct {
	Tag    string `json:"tag"`
	Mode   string `json:"mode"` // "" when no free node is configured
	CoreUp bool   `json:"core_running"`
	// Registered is whether a profile is saved for the current mode's kind.
	// With no mode configured it is false; WarpRegistered/MasqueRegistered
	// still report whatever profiles exist from earlier modes.
	Registered       bool             `json:"registered"`
	WarpRegistered   bool             `json:"warp_registered"`
	MasqueRegistered bool             `json:"masque_registered"`
	Profile          *FreeNodeProfile `json:"profile,omitempty"`
	// Endpoint is the manual endpoint pin state (warp_endpoint.go):
	// auto for the profile default, manual for a pinned ip:port.
	Endpoint *FreeNodeEndpoint `json:"endpoint"`
	LastTest *FreeNodeTest     `json:"last_test,omitempty"`
}

type FreeNodeService struct {
	ConfigService
}

var (
	freeNodeTestMu   sync.Mutex
	freeNodeLastTest *FreeNodeTest
)

// freeNodeObjects reads the stored endpoint/outbound rows for the tag. A row
// with the tag but a foreign type is not the free node's: it is reported so
// callers refuse to overwrite an operator's own object.
func freeNodeObjects(db *gorm.DB) (endpoint *model.Endpoint, outbound *model.Outbound, err error) {
	var ep model.Endpoint
	err = db.Where("tag = ?", FreeNodeTag).First(&ep).Error
	if err == nil {
		endpoint = &ep
	} else if err != gorm.ErrRecordNotFound {
		return nil, nil, err
	}
	var ob model.Outbound
	err = db.Where("tag = ?", FreeNodeTag).First(&ob).Error
	if err == nil {
		outbound = &ob
	} else if err != gorm.ErrRecordNotFound {
		return nil, nil, err
	}
	return endpoint, outbound, nil
}

// freeNodeModeOf derives the current mode from the stored objects. The mode
// is not stored separately: the object behind the tag is the mode, and a
// second copy of that fact could only disagree with it.
func freeNodeModeOf(endpoint *model.Endpoint, outbound *model.Outbound) (FreeNodeMode, error) {
	if endpoint != nil && outbound != nil {
		return "", common.NewErrorf("tag %s is held by both an endpoint and an outbound; remove one", FreeNodeTag)
	}
	if endpoint != nil {
		if endpoint.Type != freeNodeEndpointType {
			return "", common.NewErrorf("tag %s is held by a %s endpoint, not the free node", FreeNodeTag, endpoint.Type)
		}
		var options struct {
			Amnezia json.RawMessage `json:"amnezia"`
		}
		if len(endpoint.Options) > 0 {
			if err := json.Unmarshal(endpoint.Options, &options); err != nil {
				return "", common.NewErrorf("free node endpoint options are unreadable: %v", err)
			}
		}
		if len(options.Amnezia) > 0 && string(options.Amnezia) != "null" {
			return FreeNodeAWG, nil
		}
		return FreeNodeWG, nil
	}
	if outbound != nil {
		if outbound.Type != freeNodeOutboundType {
			return "", common.NewErrorf("tag %s is held by a %s outbound, not the free node", FreeNodeTag, outbound.Type)
		}
		var options struct {
			UseHTTP2 bool `json:"use_http2"`
		}
		if len(outbound.Options) > 0 {
			if err := json.Unmarshal(outbound.Options, &options); err != nil {
				return "", common.NewErrorf("free node outbound options are unreadable: %v", err)
			}
		}
		if options.UseHTTP2 {
			return FreeNodeMasqueH2, nil
		}
		return FreeNodeMasqueH3, nil
	}
	return "", nil
}

// amneziaJunkParams generates the jc/jmin/jmax set for awg mode, from the
// Balanced-preset distribution ported at the top of this file.
func amneziaJunkParams() (map[string]interface{}, error) {
	randInt := func(min, max int64) (int64, error) {
		n, err := rand.Int(rand.Reader, big.NewInt(max-min+1))
		if err != nil {
			return 0, err
		}
		return min + n.Int64(), nil
	}
	jc, err := randInt(3, 6)
	if err != nil {
		return nil, err
	}
	jmin, err := randInt(40, 89)
	if err != nil {
		return nil, err
	}
	spread, err := randInt(50, 250)
	if err != nil {
		return nil, err
	}
	params := map[string]interface{}{
		"jc":   jc,
		"jmin": jmin,
		"jmax": jmin + spread,
	}
	if err := validateAmneziaJunk(params); err != nil {
		return nil, err
	}
	return params, nil
}

// validateAmneziaJunk applies the s-ui-x-extended bounds: combinations
// outside them make the handshake silently never complete.
func validateAmneziaJunk(params map[string]interface{}) error {
	get := func(key string) int64 {
		switch v := params[key].(type) {
		case int64:
			return v
		case int:
			return int64(v)
		case float64:
			return int64(v)
		}
		return 0
	}
	jc, jmin, jmax := get("jc"), get("jmin"), get("jmax")
	if jc < 0 || jc > 128 {
		return common.NewErrorf("amnezia jc must be between 0 and 128")
	}
	if jmin < 0 || jmin > 1280 || jmax < 0 || jmax > 1280 {
		return common.NewErrorf("amnezia jmin/jmax must be between 0 and 1280")
	}
	if jmin > jmax {
		return common.NewErrorf("amnezia jmin (%d) must not exceed jmax (%d)", jmin, jmax)
	}
	return nil
}

// freeNodeObject builds the stored row for a mode. Options are the sing-box
// options verbatim (option.WARPEndpointOptions / option.MASQUEOutboundOptions
// in the extended core): an empty profile object means "register or reuse
// the saved profile", which is the whole point of the profile store.
func freeNodeObject(mode FreeNodeMode) (endpoint *model.Endpoint, outbound *model.Outbound, err error) {
	return freeNodeObjectWithEndpoint(mode, "")
}

// freeNodeObjectWithEndpoint is freeNodeObject with the pinned endpoint
// address ("" for auto) written into the options, so a mode switch does
// not silently drop the pin.
func freeNodeObjectWithEndpoint(mode FreeNodeMode, address string) (endpoint *model.Endpoint, outbound *model.Outbound, err error) {
	endpoint, outbound, err = freeNodeObjectBare(mode)
	if err != nil || address == "" {
		return endpoint, outbound, err
	}
	if endpoint != nil {
		endpoint.Options, err = applyWarpEndpointToOptions(endpoint.Options, address)
	} else {
		outbound.Options, err = applyWarpEndpointToOptions(outbound.Options, address)
	}
	if err != nil {
		return nil, nil, err
	}
	return endpoint, outbound, nil
}

func freeNodeObjectBare(mode FreeNodeMode) (endpoint *model.Endpoint, outbound *model.Outbound, err error) {
	switch mode {
	case FreeNodeWG:
		options, err := json.Marshal(map[string]interface{}{})
		if err != nil {
			return nil, nil, err
		}
		return &model.Endpoint{Type: freeNodeEndpointType, Tag: FreeNodeTag, Options: options}, nil, nil
	case FreeNodeAWG:
		junk, err := amneziaJunkParams()
		if err != nil {
			return nil, nil, err
		}
		options, err := json.Marshal(map[string]interface{}{"amnezia": junk})
		if err != nil {
			return nil, nil, err
		}
		return &model.Endpoint{Type: freeNodeEndpointType, Tag: FreeNodeTag, Options: options}, nil, nil
	case FreeNodeMasqueH3, FreeNodeMasqueH2:
		opts := map[string]interface{}{}
		if mode == FreeNodeMasqueH2 {
			opts["use_http2"] = true
		}
		options, err := json.Marshal(opts)
		if err != nil {
			return nil, nil, err
		}
		return nil, &model.Outbound{Type: freeNodeOutboundType, Tag: FreeNodeTag, Options: options}, nil
	default:
		return nil, nil, common.NewErrorf("unknown free node mode: %s", mode)
	}
}

// storeFreeNodeMode replaces whatever object holds the tag with the mode's
// object, in one transaction. It refuses when the tag is held by a foreign
// object. The caller restarts the core afterwards; until then the running
// core still has the old object, which is the same save-then-restart order
// ConfigService.Save uses.
func storeFreeNodeMode(mode FreeNodeMode) error {
	db := database.GetDB()
	address, err := warpEndpointSetting(db)
	if err != nil {
		return err
	}
	endpoint, outbound, err := freeNodeObjectWithEndpoint(mode, address)
	if err != nil {
		return err
	}
	return db.Transaction(func(tx *gorm.DB) error {
		oldEndpoint, oldOutbound, err := freeNodeObjects(tx)
		if err != nil {
			return err
		}
		if _, err := freeNodeModeOf(oldEndpoint, oldOutbound); err != nil {
			return err
		}
		if oldEndpoint != nil {
			if err := tx.Delete(oldEndpoint).Error; err != nil {
				return err
			}
		}
		if oldOutbound != nil {
			if err := tx.Delete(oldOutbound).Error; err != nil {
				return err
			}
		}
		if endpoint != nil {
			return tx.Create(endpoint).Error
		}
		return tx.Create(outbound).Error
	})
}

// profileSummary reads a saved profile and extracts the showable fields.
// The warp profile Content is protocol/warp's Config JSON; the masque one
// is protocol/masque's. An unreadable profile still counts as registered --
// the kernel will fail on it at start and log why -- so the summary is
// best-effort and never an error.
func profileSummary(kind core.ProfileKind) *FreeNodeProfile {
	saved := core.LoadProfile(kind, FreeNodeTag)
	if saved == nil {
		return nil
	}
	summary := &FreeNodeProfile{Kind: string(kind), UpdatedAt: saved.LastUpdated}
	switch kind {
	case core.ProfileWARP:
		var config struct {
			Interface struct {
				Addresses struct {
					V4 string `json:"v4"`
					V6 string `json:"v6"`
				} `json:"addresses"`
			} `json:"interface"`
			Peers []struct {
				Endpoint struct {
					Host string `json:"host"`
				} `json:"endpoint"`
			} `json:"peers"`
		}
		if err := json.Unmarshal(saved.Content, &config); err == nil {
			summary.IPv4 = config.Interface.Addresses.V4
			summary.IPv6 = config.Interface.Addresses.V6
			if len(config.Peers) > 0 {
				summary.Endpoint = config.Peers[0].Endpoint.Host
			}
		}
	case core.ProfileMASQUE:
		var config struct {
			ID         string `json:"id"`
			IPv4       string `json:"ipv4"`
			IPv6       string `json:"ipv6"`
			EndpointV4 string `json:"endpoint_v4"`
			EndpointV6 string `json:"endpoint_v6"`
		}
		if err := json.Unmarshal(saved.Content, &config); err == nil {
			summary.DeviceID = config.ID
			summary.IPv4 = config.IPv4
			summary.IPv6 = config.IPv6
			summary.Endpoint = config.EndpointV4
			if summary.Endpoint == "" {
				summary.Endpoint = config.EndpointV6
			}
		}
	}
	return summary
}

// GetFreeNodeStatus reports the configured mode, registration state and the
// last test result, if any.
func (s *FreeNodeService) GetFreeNodeStatus() (*FreeNodeStatus, error) {
	endpoint, outbound, err := freeNodeObjects(database.GetDB())
	if err != nil {
		return nil, err
	}
	mode, err := freeNodeModeOf(endpoint, outbound)
	if err != nil {
		return nil, err
	}
	status := &FreeNodeStatus{
		Tag:              FreeNodeTag,
		Mode:             string(mode),
		WarpRegistered:   core.LoadProfile(core.ProfileWARP, FreeNodeTag) != nil,
		MasqueRegistered: core.LoadProfile(core.ProfileMASQUE, FreeNodeTag) != nil,
	}
	if corePtr != nil {
		status.CoreUp = corePtr.IsRunning()
	}
	if mode != "" {
		status.Profile = profileSummary(mode.profileKind())
		status.Registered = status.Profile != nil
	}
	endpointStatus, err := freeNodeEndpointStatus(database.GetDB(), mode)
	if err != nil {
		return nil, err
	}
	status.Endpoint = endpointStatus
	freeNodeTestMu.Lock()
	if freeNodeLastTest != nil {
		last := *freeNodeLastTest
		status.LastTest = &last
	}
	freeNodeTestMu.Unlock()
	return status, nil
}

// SetFreeNodeMode stores the mode's object behind the tag and restarts the
// core with the stored config, which is also what registers a profile the
// first time a kind is used. Switching between wg and awg reuses the warp
// profile; switching to a masque mode registers a masque profile on that
// start if none is saved. A restart failure leaves the mode stored -- the
// watchdog and the next start pick it up -- and is returned as the error.
func (s *FreeNodeService) SetFreeNodeMode(mode FreeNodeMode) (*FreeNodeStatus, error) {
	if err := storeFreeNodeMode(mode); err != nil {
		return nil, err
	}
	MarkUpdated()
	if err := s.RestartCore(); err != nil {
		logger.Warning("free node: restart after mode switch to ", mode, ": ", err)
		status, statusErr := s.GetFreeNodeStatus()
		if statusErr != nil {
			return nil, err
		}
		return status, common.NewErrorf("mode stored but core restart failed: %v", err)
	}
	return s.GetFreeNodeStatus()
}

// registerWait bounds how long RegisterWarp waits for the profile to appear
// after the restart. Registration is one HTTPS round trip to Cloudflare from
// the endpoint's asynchronous start; the core start itself does not wait
// for it, so neither the restart nor a status poll proves it happened.
const registerWait = 30 * time.Second

// RegisterWarp (re)registers the free node: it ensures a mode object exists
// (wg when none is configured), drops the saved profile for that mode's
// kind, restarts the core, and waits for the fresh profile to be saved.
// Re-registering replaces the Cloudflare account and therefore the exit IP;
// the old profile is gone once this starts, so a failure leaves the node
// unregistered until a later start succeeds.
func (s *FreeNodeService) RegisterWarp() (*FreeNodeStatus, error) {
	endpoint, outbound, err := freeNodeObjects(database.GetDB())
	if err != nil {
		return nil, err
	}
	mode, err := freeNodeModeOf(endpoint, outbound)
	if err != nil {
		return nil, err
	}
	if mode == "" {
		mode = FreeNodeWG
		if err := storeFreeNodeMode(mode); err != nil {
			return nil, err
		}
		MarkUpdated()
	}
	if s.inMaintenance() {
		return nil, common.NewError("core is stopped for maintenance; registration happens when it starts")
	}
	if err := core.DeleteProfile(mode.profileKind(), FreeNodeTag); err != nil {
		return nil, common.NewErrorf("remove saved profile: %v", err)
	}
	if err := s.RestartCore(); err != nil {
		return nil, common.NewErrorf("core restart failed, profile not registered: %v", err)
	}
	deadline := time.Now().Add(registerWait)
	for {
		if core.LoadProfile(mode.profileKind(), FreeNodeTag) != nil {
			return s.GetFreeNodeStatus()
		}
		if time.Now().After(deadline) {
			status, statusErr := s.GetFreeNodeStatus()
			if statusErr != nil {
				return nil, statusErr
			}
			return status, common.NewError("registration did not complete in time; check the core log and test again")
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// TestFreeNode measures the free node as the running core sees it: delay
// against the usual generate_204 (ConfigService.CheckOutbound, which also
// resolves endpoints) and the exit IP through the same tag. The result is
// kept for GetFreeNodeStatus. A failed test is a result, not an error:
// only a missing free node is an error.
func (s *FreeNodeService) TestFreeNode() (*FreeNodeTest, error) {
	endpoint, outbound, err := freeNodeObjects(database.GetDB())
	if err != nil {
		return nil, err
	}
	mode, err := freeNodeModeOf(endpoint, outbound)
	if err != nil {
		return nil, err
	}
	if mode == "" {
		return nil, common.NewError("no free node configured; register or set a mode first")
	}
	test := &FreeNodeTest{TestedAt: time.Now()}
	delay := s.CheckOutboundDelay(FreeNodeTag, "")
	if corePtr == nil {
		test.Error = "core not running"
	} else {
		exit := corePtr.CheckExitIP(FreeNodeTag)
		test.ExitIP = exit.IP
		test.DelayMs = delay.Delay
		if test.DelayMs == 0 {
			test.DelayMs = exit.Delay
		}
		switch {
		case exit.OK && delay.OK:
			test.OK = true
		case !exit.OK:
			test.Error = exit.Error
		default:
			test.Error = delay.Error
		}
	}
	freeNodeTestMu.Lock()
	stored := *test
	freeNodeLastTest = &stored
	freeNodeTestMu.Unlock()
	return test, nil
}
