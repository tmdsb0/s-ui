package service

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alireza0/s-ui/core"
	"github.com/alireza0/s-ui/database"
)

func TestParseWarpEndpointAddress(t *testing.T) {
	for _, good := range []string{"162.159.198.2:443", "162.159.192.1:2408", "[2606:4700:103::2]:443"} {
		if _, err := parseWarpEndpointAddress(good); err != nil {
			t.Errorf("parse %q: %v", good, err)
		}
	}
	for _, bad := range []string{"", "engage.cloudflareclient.com:2408", "162.159.198.2", "162.159.198.2:0", "162.159.198.2:99999", "162.159.198.2:443:1"} {
		if _, err := parseWarpEndpointAddress(bad); err == nil {
			t.Errorf("parse %q accepted", bad)
		}
	}
}

// Candidates stay inside the hiddify warpscan ranges cited in
// warp_endpoint.go, respect the 20 cap, and put the current pin first.
func TestWarpEndpointCandidates(t *testing.T) {
	inPrefixes := func(address string, prefixes []netip.Prefix, ports []uint16) bool {
		addrPort, err := netip.ParseAddrPort(address)
		if err != nil {
			return false
		}
		portOK := false
		for _, port := range ports {
			if addrPort.Port() == port {
				portOK = true
			}
		}
		if !portOK {
			return false
		}
		for _, prefix := range prefixes {
			if prefix.Contains(addrPort.Addr()) {
				return true
			}
		}
		return false
	}
	for _, mode := range []FreeNodeMode{FreeNodeWG, FreeNodeAWG} {
		candidates := warpEndpointCandidates(mode, "")
		if len(candidates) != warpScanMaxCandidates {
			t.Fatalf("%s candidates = %d, want %d", mode, len(candidates), warpScanMaxCandidates)
		}
		for _, candidate := range candidates {
			if !inPrefixes(candidate, warpWireGuardPrefixes, warpWireGuardPorts) {
				t.Fatalf("%s candidate %s outside the cited ranges/ports", mode, candidate)
			}
		}
	}
	// MASQUE H3: only 162.159.198.1/.2, on the MASQUE ports.
	candidates := warpEndpointCandidates(FreeNodeMasqueH3, "")
	if len(candidates) > warpScanMaxCandidates {
		t.Fatalf("masque-h3 candidates = %d", len(candidates))
	}
	for _, candidate := range candidates {
		if !inPrefixes(candidate, []netip.Prefix{
			netip.MustParsePrefix("162.159.198.1/32"),
			netip.MustParsePrefix("162.159.198.2/32"),
		}, warpMasquePorts) {
			t.Fatalf("masque-h3 candidate %s outside 162.159.198.1/.2 MASQUE ports", candidate)
		}
	}
	// MASQUE H2: inside 162.159.198.0/24, never .0/.1, default present.
	candidates = warpEndpointCandidates(FreeNodeMasqueH2, "")
	foundDefault := false
	for _, candidate := range candidates {
		if !inPrefixes(candidate, []netip.Prefix{netip.MustParsePrefix("162.159.198.0/24")}, warpMasquePorts) {
			t.Fatalf("masque-h2 candidate %s outside 162.159.198.0/24", candidate)
		}
		if strings.HasPrefix(candidate, "162.159.198.0:") || strings.HasPrefix(candidate, "162.159.198.1:") {
			t.Fatalf("masque-h2 candidate %s is the network/.1 address", candidate)
		}
		if candidate == "162.159.198.2:443" {
			foundDefault = true
		}
	}
	if !foundDefault {
		t.Fatal("masque-h2 candidates miss the kernel default 162.159.198.2:443")
	}
	// The current pin leads, even outside the sampled ranges.
	candidates = warpEndpointCandidates(FreeNodeWG, "203.0.113.7:2408")
	if candidates[0] != "203.0.113.7:2408" || len(candidates) > warpScanMaxCandidates {
		t.Fatalf("candidates with current pin = %v", candidates)
	}
}

// All four modes carry the pin as address/port in the stored options
// (option/warp.go and option/masque.go in the extended core), preserving
// the mode's other fields, and the resulting objects pass CheckConfig.
func TestWarpEndpointFourModesCheckConfig(t *testing.T) {
	t.Setenv("SUI_DB_FOLDER", t.TempDir())
	for _, mode := range []FreeNodeMode{FreeNodeWG, FreeNodeAWG, FreeNodeMasqueH3, FreeNodeMasqueH2} {
		endpoint, outbound, err := freeNodeObjectWithEndpoint(mode, "162.159.198.2:443")
		if err != nil {
			t.Fatal(err)
		}
		var raw json.RawMessage
		if mode.isEndpoint() {
			raw = endpoint.Options
		} else {
			raw = outbound.Options
		}
		var options map[string]interface{}
		if err := json.Unmarshal(raw, &options); err != nil {
			t.Fatal(err)
		}
		if options["address"] != "162.159.198.2" || options["port"] != float64(443) {
			t.Fatalf("%s pinned options = %v", mode, options)
		}
		switch mode {
		case FreeNodeAWG:
			if _, ok := options["amnezia"]; !ok {
				t.Fatalf("awg lost amnezia params: %v", options)
			}
		case FreeNodeMasqueH2:
			if options["use_http2"] != true {
				t.Fatalf("masque-h2 lost use_http2: %v", options)
			}
		}
		var config string
		if mode.isEndpoint() {
			inner := strings.TrimSuffix(strings.TrimPrefix(string(raw), "{"), "}")
			if inner != "" {
				inner = "," + inner
			}
			config = fmt.Sprintf(`{"log":{"level":"error"},"endpoints":[{"type":"warp","tag":"warp-free"%s}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`, inner)
		} else {
			inner := strings.TrimSuffix(strings.TrimPrefix(string(raw), "{"), "}")
			if inner != "" {
				inner = "," + inner
			}
			config = fmt.Sprintf(`{"log":{"level":"error"},"outbounds":[{"type":"masque","tag":"warp-free"%s},{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`, inner)
		}
		if err := core.NewCore().CheckConfig([]byte(config)); err != nil {
			t.Fatalf("%s CheckConfig: %v\nconfig: %s", mode, err, config)
		}
		// The probe config for the same candidate checks too.
		probe, err := warpProbeConfig(mode, raw, "162.159.192.1:2408")
		if err != nil {
			t.Fatal(err)
		}
		if err := core.NewCore().CheckConfig(probe); err != nil {
			t.Fatalf("%s probe CheckConfig: %v\nconfig: %s", mode, err, probe)
		}
	}
}

// Pin, persist, switch mode (pin carried), clear back to auto; and the
// no-free-node refusal. The core is neutralised: RestartCore with no
// corePtr would panic, so the restart path is exercised only through
// the stored state here by pointing corePtr at a stopped core.
func TestSetWarpEndpointPersists(t *testing.T) {
	t.Setenv("SUI_DB_FOLDER", t.TempDir())
	if err := database.InitDB(filepath.Join(t.TempDir(), "test.db")); err != nil {
		t.Fatal(err)
	}
	oldCore := corePtr
	corePtr = core.NewCore()
	t.Cleanup(func() { corePtr = oldCore })
	// Maintenance makes RestartCore refuse without starting anything, so
	// the test exercises the stored state only.
	if err := setVpnGateSetting(database.GetDB(), "maintenance", "true"); err != nil {
		t.Fatal(err)
	}
	service := &FreeNodeService{}

	status, err := service.GetFreeNodeStatus()
	if err != nil {
		t.Fatal(err)
	}
	if status.Endpoint == nil || status.Endpoint.Supported || status.Endpoint.Mode != "auto" {
		t.Fatalf("no-mode endpoint = %+v", status.Endpoint)
	}
	if _, err := service.SetWarpEndpoint("162.159.192.1:2408"); err == nil ||
		!strings.Contains(err.Error(), "no free node") {
		t.Fatalf("pin with no free node err = %v", err)
	}
	if _, err := service.ScanWarpEndpoints(); err == nil ||
		!strings.Contains(err.Error(), "no free node") {
		t.Fatalf("scan with no free node err = %v", err)
	}

	if err := storeFreeNodeMode(FreeNodeWG); err != nil {
		t.Fatal(err)
	}
	// The restart is refused (maintenance); the pin must still be
	// stored and reported alongside the error.
	status, err = service.SetWarpEndpoint("162.159.192.1:2408")
	if err == nil || !strings.Contains(err.Error(), "maintenance") {
		t.Fatalf("pin under maintenance err = %v", err)
	}
	if status == nil {
		t.Fatal("pin under maintenance returned no status")
	}
	if status.Endpoint.Mode != "manual" || status.Endpoint.Address != "162.159.192.1:2408" || !status.Endpoint.Supported {
		t.Fatalf("pinned endpoint = %+v", status.Endpoint)
	}
	endpoint, _, err := freeNodeObjects(database.GetDB())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(endpoint.Options), `"address":"162.159.192.1"`) ||
		!strings.Contains(string(endpoint.Options), `"port":2408`) {
		t.Fatalf("stored wg options = %s", endpoint.Options)
	}
	if _, err := service.SetWarpEndpoint("not-an-address"); err == nil {
		t.Fatal("invalid pin accepted")
	}

	// A mode switch carries the pin into the masque outbound.
	if err := storeFreeNodeMode(FreeNodeMasqueH2); err != nil {
		t.Fatal(err)
	}
	_, outbound, err := freeNodeObjects(database.GetDB())
	if err != nil {
		t.Fatal(err)
	}
	if outbound == nil || !strings.Contains(string(outbound.Options), `"address":"162.159.192.1"`) ||
		!strings.Contains(string(outbound.Options), `"use_http2":true`) {
		t.Fatalf("stored masque options after mode switch = %+v", outbound)
	}

	// address=auto clears the pin and the fields.
	status, err = service.SetWarpEndpoint("auto")
	if err == nil || status == nil {
		t.Fatalf("clear under maintenance status=%+v err=%v", status, err)
	}
	if status.Endpoint.Mode != "auto" || status.Endpoint.Address != "" {
		t.Fatalf("cleared endpoint = %+v", status.Endpoint)
	}
	_, outbound, err = freeNodeObjects(database.GetDB())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(outbound.Options), "address") {
		t.Fatalf("options after clear = %s", outbound.Options)
	}
}

// Scan with an injected probe: results sorted fastest first, failures
// last with latency -1, the current pin flagged. The profile store is
// seeded so the registration guard passes without a network.
func TestScanWarpEndpointsInjectedProbe(t *testing.T) {
	t.Setenv("SUI_DB_FOLDER", t.TempDir())
	if err := database.InitDB(filepath.Join(t.TempDir(), "test.db")); err != nil {
		t.Fatal(err)
	}
	if err := storeFreeNodeMode(FreeNodeMasqueH3); err != nil {
		t.Fatal(err)
	}
	// Unregistered: the scan must refuse rather than let a temporary
	// endpoint register a fresh account.
	service := &FreeNodeService{}
	if _, err := service.ScanWarpEndpoints(); err == nil ||
		!strings.Contains(err.Error(), "not registered") {
		t.Fatalf("scan unregistered err = %v", err)
	}
	// Seed a saved profile in a fresh profile-store folder (the store
	// re-derives its path from SUI_DB_FOLDER per call).
	profileDir := t.TempDir()
	t.Setenv("SUI_DB_FOLDER", profileDir)
	seed := fmt.Sprintf(`{"entries":{"masque/warp-free":{"content":%q,"last_updated":"2026-01-01T00:00:00Z"}}}`,
		base64.StdEncoding.EncodeToString([]byte(`{}`)))
	if err := os.WriteFile(filepath.Join(profileDir, "profile-cache.json"), []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	if core.LoadProfile(core.ProfileMASQUE, FreeNodeTag) == nil {
		t.Fatal("seeded profile not loaded")
	}
	// Pin the default so it is flagged current.
	if err := setVpnGateSetting(database.GetDB(), settingWarpEndpointAddress, "162.159.198.2:443"); err != nil {
		t.Fatal(err)
	}
	oldProbe := warpCandidateProbe
	warpCandidateProbe = func(mode FreeNodeMode, storedOptions json.RawMessage, address string, timeout time.Duration) (int, string, error) {
		if address == "162.159.198.2:443" {
			return 42, "203.0.113.200", nil
		}
		if strings.HasSuffix(address, ":443") {
			return 90, "203.0.113.201", nil
		}
		return -1, "", errors.New("synthetic probe failure")
	}
	t.Cleanup(func() { warpCandidateProbe = oldProbe })

	scan, err := service.ScanWarpEndpoints()
	if err != nil {
		t.Fatal(err)
	}
	if scan.Mode != "manual" || len(scan.Candidates) == 0 || len(scan.Candidates) > warpScanMaxCandidates {
		t.Fatalf("scan = %+v", scan)
	}
	first := scan.Candidates[0]
	if first.Address != "162.159.198.2:443" || first.LatencyMs != 42 || first.ExitIP != "203.0.113.200" || !first.Current {
		t.Fatalf("fastest candidate = %+v", first)
	}
	last := scan.Candidates[len(scan.Candidates)-1]
	if last.LatencyMs != -1 || last.Error == "" || last.ExitIP != "" {
		t.Fatalf("failed candidate = %+v", last)
	}
	for i := 1; i < len(scan.Candidates); i++ {
		prev, cur := scan.Candidates[i-1], scan.Candidates[i]
		if prev.LatencyMs >= 0 && cur.LatencyMs >= 0 && prev.LatencyMs > cur.LatencyMs {
			t.Fatalf("candidates not sorted: %+v", scan.Candidates)
		}
	}
}
