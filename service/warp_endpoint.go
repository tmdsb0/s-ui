// Manual WARP endpoint selection for the free node: pin warp-free to one
// Cloudflare endpoint address (ip:port) instead of the address the
// registration profile carries, and scan candidate endpoints by really
// dialling through each one.
//
// All four modes support pinning in the extended core: the warp endpoint
// (option/warp.go WARPEndpointOptions.Address/Port, applied in
// protocol/warp/endpoint.go over the profile peer) and the masque outbound
// (option/masque.go MASQUEOutboundOptions.Address/Port, applied in
// protocol/masque/outbound.go over the profile endpoint, port defaulting
// to 443). So the stored options of whichever object holds warp-free just
// gain address/port fields; clearing them restores the profile default.
//
// Candidate ranges are not invented here. They are the ranges hiddify's
// scanner probes (audit-core/hiddify-sing-box/hiddify/warpscan/):
//   - wireguard.go: WireGuardCIDRs narrow /24s 162.159.192.0/24,
//     162.159.193.0/24, 162.159.195.0/24, 188.114.96.0/24 .. 188.114.99.0/24
//     and WireGuardPorts (2408 first among equals here, plus 500/1701/4500
//     sampled from that list). The wider /21, /20 and 8.x ranges in the
//     same list are left out: a 20-candidate scan belongs in the ranges
//     that answer most.
//   - masque.go: MASQUEQUICCIDRs is only 162.159.198.1/32 and
//     162.159.198.2/32 for HTTP/3 ("over QUIC only the first two addresses
//     of each family answer"), MASQUEHTTP2CIDRs is 162.159.198.0/24 for
//     HTTP/2, both on MASQUEPorts {443, 500, 1701, 4443, 4500, 8095, 8443}.
//
// The kernel defaults agree: MASQUE H2 default 162.159.198.2
// (common/cloudflare/constant.go DefaultEndpointH2V4 in sing-box-extended)
// and the WireGuard profile peer engage.cloudflareclient.com:2408.
// Candidates are IPv4 only; the ranges' IPv6 halves are not scanned.
package service

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/alireza0/s-ui/core"
	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/logger"
	"github.com/alireza0/s-ui/util/common"

	"gorm.io/gorm"
)

// settingWarpEndpointAddress holds the pinned endpoint as "ip:port";
// absent or empty means auto (the profile/kernel default).
const settingWarpEndpointAddress = "warp_endpoint_address"

// FreeNodeEndpoint is the endpoint block of getFreeNode.
type FreeNodeEndpoint struct {
	Mode string `json:"mode"` // "auto" or "manual"
	// Address is the pinned ip:port in manual mode, empty in auto (the
	// profile default is in the status profile summary, not repeated
	// here, so it cannot be mistaken for a pin).
	Address   string `json:"address"`
	Supported bool   `json:"supported"`
	Note      string `json:"note"`
}

// WarpEndpointCandidate is one scanned candidate. LatencyMs is the whole
// exit-IP request through a temporary tunnel to this endpoint, handshake
// included; -1 with Error set when it did not answer.
type WarpEndpointCandidate struct {
	Address   string `json:"address"`
	LatencyMs int    `json:"latency_ms"`
	ExitIP    string `json:"exit_ip"`
	Error     string `json:"error"`
	Current   bool   `json:"current"`
}

// WarpEndpointScan is what scanWarpEndpoints returns. Mode is the
// endpoint selection mode (auto/manual), as in getFreeNode's endpoint.
type WarpEndpointScan struct {
	Candidates []WarpEndpointCandidate `json:"candidates"`
	Mode       string                  `json:"mode"`
	Note       string                  `json:"note"`
}

const (
	warpScanMaxCandidates  = 20
	warpScanOverallTimeout = 60 * time.Second
	warpScanProbeTimeout   = 10 * time.Second
	warpScanConcurrency    = 4
)

// parseWarpEndpointAddress validates a pinned endpoint: an IP literal and
// a port, nothing else. A hostname would reintroduce DNS choice of the
// very address being pinned, and the masque outbound rejects non-IP
// addresses at start anyway (protocol/masque/outbound.go).
func parseWarpEndpointAddress(address string) (netip.AddrPort, error) {
	address = strings.TrimSpace(address)
	addrPort, err := netip.ParseAddrPort(address)
	if err != nil {
		return netip.AddrPort{}, common.NewErrorf("invalid endpoint address %q: want ip:port such as 162.159.198.2:443", address)
	}
	if addrPort.Port() == 0 {
		return netip.AddrPort{}, common.NewErrorf("invalid endpoint address %q: port must not be 0", address)
	}
	return addrPort, nil
}

func warpEndpointSetting(db *gorm.DB) (string, error) {
	value, ok, err := vpnGateSetting(db, settingWarpEndpointAddress)
	if err != nil || !ok {
		return "", err
	}
	if _, err := parseWarpEndpointAddress(value); err != nil {
		// A hand-edited setting must not wedge the status or be written
		// into the core config; treat it as auto and say so in the log.
		logger.Warning("warp endpoint: ignoring invalid stored address ", value)
		return "", nil
	}
	return value, nil
}

// freeNodeEndpointStatus builds the endpoint block for a mode ("" when no
// free node is configured).
func freeNodeEndpointStatus(db *gorm.DB, mode FreeNodeMode) (*FreeNodeEndpoint, error) {
	address, err := warpEndpointSetting(db)
	if err != nil {
		return nil, err
	}
	endpoint := &FreeNodeEndpoint{Mode: "auto", Address: address}
	if address != "" {
		endpoint.Mode = "manual"
	}
	if mode == "" {
		endpoint.Supported = false
		endpoint.Note = "no free node configured; register or set a mode first"
		return endpoint, nil
	}
	endpoint.Supported = true
	if address != "" {
		endpoint.Note = fmt.Sprintf("warp-free (%s) is pinned to %s; set address=auto to return to the profile default", mode, address)
	} else {
		endpoint.Note = fmt.Sprintf("warp-free (%s) uses the profile default endpoint; scan and pin an address to fix it", mode)
	}
	return endpoint, nil
}

// applyWarpEndpointToOptions sets or clears address/port in a stored
// options object, preserving everything else (amnezia, use_http2, ...).
func applyWarpEndpointToOptions(raw json.RawMessage, address string) (json.RawMessage, error) {
	options := map[string]interface{}{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &options); err != nil {
			return nil, common.NewErrorf("free node options are unreadable: %v", err)
		}
	}
	if address == "" {
		delete(options, "address")
		delete(options, "port")
	} else {
		addrPort, err := parseWarpEndpointAddress(address)
		if err != nil {
			return nil, err
		}
		options["address"] = addrPort.Addr().String()
		options["port"] = addrPort.Port()
	}
	return json.Marshal(options)
}

// SetWarpEndpoint pins warp-free to address (ip:port), or restores auto
// for address "auto"/"". The pin is persisted and written into the stored
// warp-free object in one transaction, then the core restarts with it; a
// later mode switch carries the pin into the new mode's object
// (storeFreeNodeMode). All four modes support the address/port fields, so
// the only unsupported case is no free node configured at all.
func (s *FreeNodeService) SetWarpEndpoint(address string) (*FreeNodeStatus, error) {
	address = strings.TrimSpace(address)
	if address == "auto" {
		address = ""
	}
	if address != "" {
		addrPort, err := parseWarpEndpointAddress(address)
		if err != nil {
			return nil, err
		}
		address = addrPort.String()
	}
	db := database.GetDB()
	err := db.Transaction(func(tx *gorm.DB) error {
		endpoint, outbound, err := freeNodeObjects(tx)
		if err != nil {
			return err
		}
		mode, err := freeNodeModeOf(endpoint, outbound)
		if err != nil {
			return err
		}
		if mode == "" {
			return common.NewError("no free node configured; register or set a mode before pinning an endpoint")
		}
		if endpoint != nil {
			options, err := applyWarpEndpointToOptions(endpoint.Options, address)
			if err != nil {
				return err
			}
			endpoint.Options = options
			if err := tx.Save(endpoint).Error; err != nil {
				return err
			}
		} else {
			options, err := applyWarpEndpointToOptions(outbound.Options, address)
			if err != nil {
				return err
			}
			outbound.Options = options
			if err := tx.Save(outbound).Error; err != nil {
				return err
			}
		}
		return setVpnGateSetting(tx, settingWarpEndpointAddress, address)
	})
	if err != nil {
		return nil, err
	}
	MarkUpdated()
	if err := s.RestartCore(); err != nil {
		logger.Warning("warp endpoint: restart after setting ", address, ": ", err)
		status, statusErr := s.GetFreeNodeStatus()
		if statusErr != nil {
			return nil, err
		}
		return status, common.NewErrorf("endpoint stored but core restart failed: %v", err)
	}
	return s.GetFreeNodeStatus()
}

// --- candidates -------------------------------------------------------------

// Candidate ranges and ports, from hiddify warpscan as cited at the top
// of this file. Only the narrow WireGuard /24s are sampled.
var (
	warpWireGuardPrefixes = []netip.Prefix{
		netip.MustParsePrefix("162.159.192.0/24"),
		netip.MustParsePrefix("162.159.193.0/24"),
		netip.MustParsePrefix("162.159.195.0/24"),
		netip.MustParsePrefix("188.114.96.0/24"),
		netip.MustParsePrefix("188.114.97.0/24"),
		netip.MustParsePrefix("188.114.98.0/24"),
		netip.MustParsePrefix("188.114.99.0/24"),
	}
	// 2408 is the profile default port; 500/1701/4500 are sampled from
	// WireGuardPorts for networks that block 2408.
	warpWireGuardPorts = []uint16{2408, 500, 1701, 4500}
	warpMasquePorts    = []uint16{443, 500, 1701, 4443, 4500, 8095, 8443}
)

// samplePrefixAddr draws a random host address from an IPv4 prefix,
// skipping the network and broadcast addresses of a /24.
func samplePrefixAddr(prefix netip.Prefix) netip.Addr {
	base := prefix.Masked().Addr().As4()
	hostBits := 32 - prefix.Bits()
	for {
		n := rand.Uint32() & ((uint32(1) << hostBits) - 1)
		if hostBits >= 8 && (n == 0 || n == (uint32(1)<<hostBits)-1) {
			continue
		}
		addr := base
		value := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
		value += n
		addr[0], addr[1], addr[2], addr[3] = byte(value>>24), byte(value>>16), byte(value>>8), byte(value)
		return netip.AddrFrom4(addr)
	}
}

// warpEndpointCandidates generates at most warpScanMaxCandidates
// candidates for the mode, current pin first when there is one. Sampling
// is random per scan, like the hiddify scanner's walk of the space, so
// repeated scans cover more of the ranges than one fixed list would.
func warpEndpointCandidates(mode FreeNodeMode, current string) []string {
	seen := map[string]bool{}
	candidates := []string{}
	add := func(address string) {
		if len(candidates) >= warpScanMaxCandidates || seen[address] {
			return
		}
		seen[address] = true
		candidates = append(candidates, address)
	}
	if current != "" {
		add(current)
	}
	switch mode {
	case FreeNodeMasqueH3:
		// QUIC answers only on 162.159.198.1/.2 (MASQUEQUICCIDRs); the
		// variation is the port.
		for _, port := range warpMasquePorts {
			add(netip.AddrPortFrom(netip.MustParseAddr("162.159.198.1"), port).String())
			add(netip.AddrPortFrom(netip.MustParseAddr("162.159.198.2"), port).String())
		}
	case FreeNodeMasqueH2:
		// The whole 162.159.198.0/24 answers over HTTP/2 except .0/.1
		// (MASQUEHTTP2CIDRs); .2:443 is the kernel default.
		add("162.159.198.2:443")
		prefix := netip.MustParsePrefix("162.159.198.0/24")
		for len(candidates) < warpScanMaxCandidates-4 {
			addr := samplePrefixAddr(prefix)
			if addr.String() == "162.159.198.1" {
				continue
			}
			add(netip.AddrPortFrom(addr, 443).String())
		}
		for _, port := range []uint16{500, 1701, 8443, 4443} {
			add(netip.AddrPortFrom(netip.MustParseAddr("162.159.198.2"), port).String())
		}
	default: // wg, awg
		// Two sampled addresses per narrow /24 on the default port,
		// then a few alternate ports on sampled addresses.
		for _, prefix := range warpWireGuardPrefixes {
			for i := 0; i < 2; i++ {
				add(netip.AddrPortFrom(samplePrefixAddr(prefix), 2408).String())
			}
		}
		for _, port := range warpWireGuardPorts[1:] {
			prefix := warpWireGuardPrefixes[rand.IntN(len(warpWireGuardPrefixes))]
			add(netip.AddrPortFrom(samplePrefixAddr(prefix), port).String())
		}
		for len(candidates) < warpScanMaxCandidates {
			prefix := warpWireGuardPrefixes[rand.IntN(len(warpWireGuardPrefixes))]
			add(netip.AddrPortFrom(samplePrefixAddr(prefix), 2408).String())
		}
	}
	return candidates
}

// --- scanning ---------------------------------------------------------------

// warpProbeConfig builds the throwaway core config for one candidate: the
// stored warp-free object with its endpoint pinned to the candidate, a
// direct outbound, and nothing else. The tag stays warp-free so the
// temporary box loads the saved registration profile from the profile
// store (core/box.go) instead of registering a new account; the caller
// must have checked a profile exists.
func warpProbeConfig(mode FreeNodeMode, storedOptions json.RawMessage, address string) ([]byte, error) {
	options, err := applyWarpEndpointToOptions(storedOptions, address)
	if err != nil {
		return nil, err
	}
	object := map[string]interface{}{"tag": FreeNodeTag}
	var fields map[string]interface{}
	if err := json.Unmarshal(options, &fields); err != nil {
		return nil, err
	}
	for key, value := range fields {
		object[key] = value
	}
	config := map[string]interface{}{
		"log":       map[string]interface{}{"level": "error"},
		"dns":       map[string]interface{}{"servers": []interface{}{map[string]interface{}{"type": "local", "tag": "local"}}},
		"route":     map[string]interface{}{"final": FreeNodeTag, "default_domain_resolver": "local"},
		"outbounds": []interface{}{map[string]interface{}{"type": "direct", "tag": "direct"}},
	}
	if mode.isEndpoint() {
		object["type"] = "warp"
		config["endpoints"] = []interface{}{object}
	} else {
		object["type"] = "masque"
		config["outbounds"] = []interface{}{object, map[string]interface{}{"type": "direct", "tag": "direct"}}
	}
	return json.Marshal(config)
}

// warpCandidateProbe really tests one candidate: a temporary core box
// whose only egress is warp-free pinned to the candidate, dialled for the
// exit IP, then stopped. Nothing is written to the panel config or the
// database; the saved profile is read, never replaced (the scan refuses
// to run unregistered, so the temporary endpoint has no reason to
// register). A variable so tests can inject results without a network.
var warpCandidateProbe = func(mode FreeNodeMode, storedOptions json.RawMessage, address string, timeout time.Duration) (int, string, error) {
	config, err := warpProbeConfig(mode, storedOptions, address)
	if err != nil {
		return -1, "", err
	}
	probe := core.NewCore()
	if err := probe.Start(config); err != nil {
		return -1, "", common.NewErrorf("start probe core: %v", err)
	}
	defer probe.Stop()
	exit := probe.CheckExitIPTimeout(FreeNodeTag, timeout)
	if !exit.OK {
		return -1, "", common.NewError(exit.Error)
	}
	return int(exit.Delay), exit.IP, nil
}

// ScanWarpEndpoints probes up to 20 candidates for the current mode in
// parallel (bounded concurrency, per-candidate and overall timeouts) and
// reports real latency and exit IP per candidate, fastest first. It
// changes no configuration: pinning is SetWarpEndpoint's job.
func (s *FreeNodeService) ScanWarpEndpoints() (*WarpEndpointScan, error) {
	db := database.GetDB()
	endpoint, outbound, err := freeNodeObjects(db)
	if err != nil {
		return nil, err
	}
	mode, err := freeNodeModeOf(endpoint, outbound)
	if err != nil {
		return nil, err
	}
	if mode == "" {
		return nil, common.NewError("no free node configured; register or set a mode before scanning endpoints")
	}
	if core.LoadProfile(mode.profileKind(), FreeNodeTag) == nil {
		return nil, common.NewError("free node is not registered yet; register first, scanning reuses the saved profile")
	}
	current, err := warpEndpointSetting(db)
	if err != nil {
		return nil, err
	}
	var storedOptions json.RawMessage
	if endpoint != nil {
		storedOptions = endpoint.Options
	} else {
		storedOptions = outbound.Options
	}
	addresses := warpEndpointCandidates(mode, current)
	results := make([]WarpEndpointCandidate, len(addresses))
	ctx, cancel := context.WithTimeout(context.Background(), warpScanOverallTimeout)
	defer cancel()
	semaphore := make(chan struct{}, warpScanConcurrency)
	var wg sync.WaitGroup
	for i, address := range addresses {
		wg.Add(1)
		go func(i int, address string) {
			defer wg.Done()
			result := WarpEndpointCandidate{Address: address, LatencyMs: -1, Current: address == current && current != ""}
			select {
			case semaphore <- struct{}{}:
				defer func() { <-semaphore }()
			case <-ctx.Done():
				result.Error = "scan timed out"
				results[i] = result
				return
			}
			timeout := warpScanProbeTimeout
			if deadline, ok := ctx.Deadline(); ok {
				if remaining := time.Until(deadline); remaining < timeout {
					timeout = remaining
				}
			}
			if timeout <= 0 {
				result.Error = "scan timed out"
				results[i] = result
				return
			}
			latency, exitIP, err := warpCandidateProbe(mode, storedOptions, address, timeout)
			if err != nil {
				result.Error = err.Error()
			} else {
				result.LatencyMs = latency
				result.ExitIP = exitIP
			}
			results[i] = result
		}(i, address)
	}
	wg.Wait()
	sort.SliceStable(results, func(i, j int) bool {
		if (results[i].LatencyMs < 0) != (results[j].LatencyMs < 0) {
			return results[j].LatencyMs < 0
		}
		return results[i].LatencyMs < results[j].LatencyMs
	})
	scanMode := "auto"
	if current != "" {
		scanMode = "manual"
	}
	return &WarpEndpointScan{
		Candidates: results,
		Mode:       scanMode,
		Note: fmt.Sprintf("scanned %d IPv4 candidates for %s by dialling through a temporary tunnel per candidate; latency includes the handshake, exit_ip is where that tunnel leaves. Pinning is separate (setWarpEndpoint)",
			len(results), mode),
	}, nil
}
