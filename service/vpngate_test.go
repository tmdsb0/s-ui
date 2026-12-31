package service

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alireza0/s-ui/core"
	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
)

// All fixture data here is synthetic: invented hostnames, documentation
// IP ranges (203.0.113.0/24) and certificates generated in the test. No
// real VPN Gate node data is used.

// vpnGateTestPEMs generates a throwaway CA and client certificate/key in
// the shape the published configs carry, so the generated endpoint can go
// through the core's own config check.
func vpnGateTestPEMs(t *testing.T) (ca, cert, key string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "example-vpngate-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "example-vpngate-client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTemplate, caTemplate, &clientKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	ca = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	cert = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER}))
	key = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return ca, cert, key
}

// vpnGateTestConfig is a synthetic client config in the shape observed in
// the published list: proto tcp, cipher/data-ciphers AES-128-CBC, auth
// SHA1, auth-user-pass commented out, inline ca/cert/key. Extra lines can
// be appended by the caller.
func vpnGateTestConfig(t *testing.T, remoteIP string, extra string) string {
	t.Helper()
	ca, cert, key := vpnGateTestPEMs(t)
	return fmt.Sprintf(`client
dev tun
proto tcp
remote %s 1590
resolv-retry infinite
nobind
persist-key
persist-tun
cipher AES-128-CBC
data-ciphers AES-128-CBC
auth SHA1
#auth-user-pass
verb 3
<ca>
%s</ca>
<cert>
%s</cert>
<key>
%s</key>
%s`, remoteIP, ca, cert, key, extra)
}

type vpnGateFixtureRow struct {
	hostname, ip, ping, speed, countryLong, countryShort, operator, config string
}

// vpnGateFixtureCSV renders rows as an api/iphone list: banner, #-header,
// quoted fields where needed, closing "*".
func vpnGateFixtureCSV(t *testing.T, rows []vpnGateFixtureRow) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteString("*vpn_servers\n")
	writer := csv.NewWriter(&buf)
	header := []string{"#HostName", "IP", "Score", "Ping", "Speed", "CountryLong", "CountryShort",
		"NumVpnSessions", "Uptime", "TotalUsers", "TotalTraffic", "LogType", "Operator", "Message",
		"OpenVPN_ConfigData_Base64"}
	if err := writer.Write(header); err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		record := []string{row.hostname, row.ip, "1000", row.ping, row.speed, row.countryLong,
			row.countryShort, "3", "100000", "10", "1000000", "2weeks", row.operator,
			"synthetic, fixture", base64.StdEncoding.EncodeToString([]byte(row.config))}
		if err := writer.Write(record); err != nil {
			t.Fatal(err)
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		t.Fatal(err)
	}
	buf.WriteString("*\n")
	return buf.Bytes()
}

// vpnGateFixtureRows is the shared pool: two measured residential JP
// nodes, one residential JP node with no ping, one unknown KR node and
// one datacenter US node with the best ping of all.
func vpnGateFixtureRows(t *testing.T) []vpnGateFixtureRow {
	t.Helper()
	return []vpnGateFixtureRow{
		{"vpn-example-jp-fiber", "203.0.113.11", "30", "50000000", "Japan", "JP", "Example's Fiber ISP", vpnGateTestConfig(t, "203.0.113.11", "")},
		{"vpn-example-jp-telecom", "203.0.113.12", "10", "10000000", "Japan", "JP", "Sample Telecom", vpnGateTestConfig(t, "203.0.113.12", "")},
		{"vpn-example-jp-noping", "203.0.113.13", "-", "999000000", "Japan", "JP", "Sample Broadband", vpnGateTestConfig(t, "203.0.113.13", "")},
		{"vpn-example-kr-volunteer", "203.0.113.21", "5", "100000000", "Korea Republic of", "KR", "Volunteer Person", vpnGateTestConfig(t, "203.0.113.21", "")},
		{"vpn-example-us-cloud", "203.0.113.31", "1", "1000000000", "United States", "US", "Hetzner Online", vpnGateTestConfig(t, "203.0.113.31", "")},
	}
}

func TestParseVpnGateList(t *testing.T) {
	rows := append(vpnGateFixtureRows(t),
		// A config that is not an OpenVPN client config, and one that is
		// not base64 at all: both skipped, neither fatal.
		vpnGateFixtureRow{"vpn-example-bad", "203.0.113.99", "9", "1000", "Japan", "JP", "Sample Telecom", "not a config"},
	)
	body := vpnGateFixtureCSV(t, rows)
	// Append a row whose config column is not base64, by hand.
	body = append(body, []byte("vpn-example-badb64,203.0.113.98,1,9,1000,Japan,JP,1,1,1,1,2weeks,Sample Telecom,msg,!!!not-base64!!!\n")...)

	nodes, err := parseVpnGateList(body, 1234567)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 5 {
		t.Fatalf("parsed %d nodes, want 5: %+v", len(nodes), nodes)
	}
	byHostname := map[string]model.VpnGateNode{}
	for _, node := range nodes {
		byHostname[node.Hostname] = node
		if node.FetchedAt != 1234567 {
			t.Fatalf("%s fetched_at = %d", node.Hostname, node.FetchedAt)
		}
		if !strings.Contains(node.OpenVPNConfig, "remote "+node.IP+" 1590") {
			t.Fatalf("%s config not decoded: %.80q", node.Hostname, node.OpenVPNConfig)
		}
	}
	fiber := byHostname["vpn-example-jp-fiber"]
	if fiber.Operator != "Example's Fiber ISP" || fiber.Ping != 30 || fiber.Speed != 50000000 ||
		fiber.CountryShort != "JP" || fiber.Class != VpnGateClassResidential {
		t.Fatalf("fiber node = %+v", fiber)
	}
	if byHostname["vpn-example-jp-noping"].Ping != 0 {
		t.Fatalf("ping \"-\" parsed as %d, want 0", byHostname["vpn-example-jp-noping"].Ping)
	}
	if byHostname["vpn-example-us-cloud"].Class != VpnGateClassDatacenter {
		t.Fatalf("cloud node class = %q", byHostname["vpn-example-us-cloud"].Class)
	}
	if byHostname["vpn-example-kr-volunteer"].Class != VpnGateClassUnknown {
		t.Fatalf("volunteer node class = %q", byHostname["vpn-example-kr-volunteer"].Class)
	}

	if _, err := parseVpnGateList([]byte("*vpn_servers\n*\n"), 0); err == nil {
		t.Fatal("empty list accepted")
	}
	if _, err := parseVpnGateList([]byte("garbage"), 0); err == nil {
		t.Fatal("garbage list accepted")
	}
}

func TestClassifyVpnGate(t *testing.T) {
	cases := []struct {
		operator, hostname, want string
	}{
		{"Hetzner Online GmbH", "vpn1", VpnGateClassDatacenter},
		{"Amazon Data Services", "vpn1", VpnGateClassDatacenter},
		{"Example Cloud Hosting", "vpn1", VpnGateClassDatacenter},
		{"Someone", "vps-tokyo-1", VpnGateClassDatacenter},
		{"Someone", "data-center-01", VpnGateClassDatacenter},
		// Datacenter wins over a residential word in the same string.
		{"Amazon Broadband", "vpn1", VpnGateClassDatacenter},
		{"Sample Telecom", "vpn1", VpnGateClassResidential},
		{"Example Fiber ISP", "vpn1", VpnGateClassResidential},
		{"City Cable", "vpn1", VpnGateClassResidential},
		{"Mobile One", "vpn1", VpnGateClassResidential},
		{"Volunteer Person", "home-pc", VpnGateClassUnknown},
		// "isp" inside an unrelated word is not a hit.
		{"Persona", "dispositivo1", VpnGateClassUnknown},
		{"", "", VpnGateClassUnknown},
	}
	for _, tc := range cases {
		class, reason := classifyVpnGate(tc.operator, tc.hostname)
		if class != tc.want {
			t.Errorf("classify(%q, %q) = %q, want %q", tc.operator, tc.hostname, class, tc.want)
		}
		if !strings.Contains(reason, "heuristic") {
			t.Errorf("classify(%q, %q) reason %q does not label itself a heuristic", tc.operator, tc.hostname, reason)
		}
	}
}

func TestSelectVpnGateNodes(t *testing.T) {
	nodes, err := parseVpnGateList(vpnGateFixtureCSV(t, vpnGateFixtureRows(t)), 1)
	if err != nil {
		t.Fatal(err)
	}

	// Residential first (measured ping ascending, ping-less last within
	// the class), then unknown; the datacenter node with ping 1 is cut
	// by the limit despite the best ping in the pool.
	applyVpnGateSelection(nodes, &VpnGateConfig{Limit: 4})
	selected := selectedVpnGateNodes(nodes)
	wantHosts := []string{"vpn-example-jp-telecom", "vpn-example-jp-fiber", "vpn-example-jp-noping", "vpn-example-kr-volunteer"}
	wantTags := []string{"vpngate-jp-1", "vpngate-jp-2", "vpngate-jp-3", "vpngate-kr-1"}
	if len(selected) != len(wantHosts) {
		t.Fatalf("selected %d nodes: %+v", len(selected), selected)
	}
	for i := range wantHosts {
		if selected[i].Hostname != wantHosts[i] || selected[i].Tag != wantTags[i] {
			t.Fatalf("selected[%d] = %s/%s, want %s/%s", i, selected[i].Hostname, selected[i].Tag, wantHosts[i], wantTags[i])
		}
	}

	// Country filter: only JP, ping-less residential last within class.
	applyVpnGateSelection(nodes, &VpnGateConfig{Countries: []string{"JP"}, Limit: 8})
	selected = selectedVpnGateNodes(nodes)
	wantHosts = []string{"vpn-example-jp-telecom", "vpn-example-jp-fiber", "vpn-example-jp-noping"}
	if len(selected) != len(wantHosts) {
		t.Fatalf("JP selected %d nodes: %+v", len(selected), selected)
	}
	for i := range wantHosts {
		if selected[i].Hostname != wantHosts[i] {
			t.Fatalf("JP selected[%d] = %s, want %s", i, selected[i].Hostname, wantHosts[i])
		}
	}
	if selected[2].Tag != "vpngate-jp-3" {
		t.Fatalf("JP selected[2] tag = %s", selected[2].Tag)
	}
}

func TestParseVpnGateOpenVPN(t *testing.T) {
	config := vpnGateTestConfig(t, "203.0.113.11", "")
	parsed, err := parseVpnGateOpenVPN(config)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Server != "203.0.113.11" || parsed.Port != 1590 || parsed.Network != "tcp" {
		t.Fatalf("remote = %s:%d/%s", parsed.Server, parsed.Port, parsed.Network)
	}
	if parsed.Cipher != "AES-128-CBC" || parsed.Auth != "SHA1" ||
		len(parsed.DataCiphers) != 1 || parsed.DataCiphers[0] != "AES-128-CBC" {
		t.Fatalf("cipher/auth/data-ciphers = %q/%q/%v", parsed.Cipher, parsed.Auth, parsed.DataCiphers)
	}
	// #auth-user-pass is commented out in the published configs and must
	// not enable credentials.
	if parsed.AuthUserPass {
		t.Fatal("commented #auth-user-pass enabled credentials")
	}
	if !strings.Contains(parsed.CA, "BEGIN CERTIFICATE") ||
		!strings.Contains(parsed.ClientCertificate, "BEGIN CERTIFICATE") ||
		!strings.Contains(parsed.ClientKey, "PRIVATE KEY") {
		t.Fatal("inline ca/cert/key not captured")
	}

	// Uncommented auth-user-pass, tls-auth block and key-direction.
	staticKey := "-----BEGIN OpenVPN Static key V1-----\n" + strings.Repeat("0123456789abcdef", 32) +
		"\n-----END OpenVPN Static key V1-----"
	extra := "auth-user-pass\nkey-direction 1\n<tls-auth>\n" + staticKey + "\n</tls-auth>\n"
	parsed, err = parseVpnGateOpenVPN(vpnGateTestConfig(t, "203.0.113.12", extra))
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.AuthUserPass {
		t.Fatal("uncommented auth-user-pass not detected")
	}
	if parsed.ControlWrapType != "tls_auth" || parsed.ControlWrapDirection != "client" ||
		!strings.Contains(parsed.ControlWrapKey, "Static key") {
		t.Fatalf("control wrap = %q/%q/%q", parsed.ControlWrapType, parsed.ControlWrapDirection, parsed.ControlWrapKey)
	}

	// tls-crypt, and a remote carrying its own proto.
	ca, _, _ := vpnGateTestPEMs(t)
	parsed, err = parseVpnGateOpenVPN("proto udp\nremote 203.0.113.13 1194 tcp\n<ca>\n" + ca + "</ca>\n" +
		"<tls-crypt>\n" + staticKey + "\n</tls-crypt>\n")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Network != "tcp" || parsed.ControlWrapType != "tls_crypt" {
		t.Fatalf("network/control wrap = %q/%q", parsed.Network, parsed.ControlWrapType)
	}

	if _, err := parseVpnGateOpenVPN("client\nproto udp\n"); err == nil {
		t.Fatal("config without remote/ca accepted")
	}
}

func TestVpnGateEndpointAndGroup(t *testing.T) {
	node := model.VpnGateNode{
		Hostname: "vpn-example-jp-telecom", IP: "203.0.113.12", CountryShort: "JP",
		Tag: "vpngate-jp-1", OpenVPNConfig: vpnGateTestConfig(t, "203.0.113.12", ""),
	}
	endpoint, err := vpnGateEndpoint(node)
	if err != nil {
		t.Fatal(err)
	}
	if endpoint.Type != "openvpn-client" || endpoint.Tag != "vpngate-jp-1" {
		t.Fatalf("endpoint = %s/%s", endpoint.Type, endpoint.Tag)
	}
	if !vpnGateManagedEndpoint(*endpoint) {
		t.Fatal("generated endpoint not recognised as managed")
	}
	var options map[string]interface{}
	if err := json.Unmarshal(endpoint.Options, &options); err != nil {
		t.Fatal(err)
	}
	if options["detour"] != FreeNodeTag || options["server"] != "203.0.113.12" ||
		options["server_port"] != float64(1590) || options["network"] != "tcp" {
		t.Fatalf("endpoint options = %v", options)
	}
	// No cipher field: the core refuses it in TLS mode; the config's
	// cipher directive maps to data_ciphers/data_ciphers_fallback.
	if _, present := options["cipher"]; present {
		t.Fatal("cipher field set; the core rejects it in TLS mode")
	}
	if options["auth"] != "SHA1" || options["data_ciphers_fallback"] != "AES-128-CBC" {
		t.Fatalf("cipher options = %v", options)
	}
	dataCiphers, _ := options["data_ciphers"].([]interface{})
	foundCBC := false
	for _, cipher := range dataCiphers {
		if cipher == "AES-128-CBC" {
			foundCBC = true
		}
	}
	if !foundCBC {
		t.Fatalf("data_ciphers %v does not offer AES-128-CBC", dataCiphers)
	}
	tlsOptions, _ := options["tls"].(map[string]interface{})
	if certificate, _ := tlsOptions["certificate"].(string); !strings.Contains(certificate, "BEGIN CERTIFICATE") {
		t.Fatalf("tls.certificate = %v", tlsOptions["certificate"])
	}
	// The public vpn/vpn credentials are always sent: many volunteer
	// servers require them although the published config comments
	// auth-user-pass out.
	if options["username"] != "vpn" || options["password"] != "vpn" {
		t.Fatalf("credentials = %v/%v", options["username"], options["password"])
	}
	if options["mtu"] != float64(1400) || options["mss_fix"] != float64(1360) {
		t.Fatalf("mtu/mss_fix = %v/%v", options["mtu"], options["mss_fix"])
	}
	// auth_retry nointeract: the kernel default "none" makes the first
	// AUTH_FAILED terminal and the endpoint dead until a core restart.
	if options["auth_retry"] != "nointeract" {
		t.Fatalf("auth_retry = %v, want nointeract", options["auth_retry"])
	}
	// A pushed tun-mtu must not override the local cap (servers push
	// 1500, which black-holes large packets inside the WARP tunnel).
	pullFilters, _ := options["pull_filters"].([]interface{})
	if len(pullFilters) != 1 {
		t.Fatalf("pull_filters = %v", options["pull_filters"])
	}
	if filter, _ := pullFilters[0].(map[string]interface{}); filter["action"] != "ignore" ||
		filter["text"] != "tun-mtu" {
		t.Fatalf("pull_filters[0] = %v", pullFilters[0])
	}
	// A config tun-mtu above the cap is capped, not kept.
	node.OpenVPNConfig = vpnGateTestConfig(t, "203.0.113.12", "tun-mtu 1500\n")
	endpoint, err = vpnGateEndpoint(node)
	if err != nil {
		t.Fatal(err)
	}
	options = nil
	if err := json.Unmarshal(endpoint.Options, &options); err != nil {
		t.Fatal(err)
	}
	if options["mtu"] != float64(1400) {
		t.Fatalf("mtu with tun-mtu 1500 = %v, want capped 1400", options["mtu"])
	}

	// With auth-user-pass enabled the public vpn/vpn credentials are set.
	node.OpenVPNConfig = vpnGateTestConfig(t, "203.0.113.12", "auth-user-pass\n")
	endpoint, err = vpnGateEndpoint(node)
	if err != nil {
		t.Fatal(err)
	}
	options = nil
	if err := json.Unmarshal(endpoint.Options, &options); err != nil {
		t.Fatal(err)
	}
	if options["username"] != "vpn" || options["password"] != "vpn" {
		t.Fatalf("credentials = %v/%v", options["username"], options["password"])
	}

	group, err := vpnGateExitOutbound([]string{"vpngate-jp-1", "vpngate-kr-1"})
	if err != nil {
		t.Fatal(err)
	}
	if group.Type != "urltest" || group.Tag != VpnGateExitTag {
		t.Fatalf("group = %s/%s", group.Type, group.Tag)
	}
	var groupOptions struct {
		Outbounds []string `json:"outbounds"`
		URL       string   `json:"url"`
		Interval  string   `json:"interval"`
	}
	if err := json.Unmarshal(group.Options, &groupOptions); err != nil {
		t.Fatal(err)
	}
	if len(groupOptions.Outbounds) != 2 || groupOptions.URL == "" || groupOptions.Interval == "" {
		t.Fatalf("group options = %+v", groupOptions)
	}

	empty, err := vpnGateExitOutbound(nil)
	if err != nil {
		t.Fatal(err)
	}
	if empty.Type != "block" || empty.Tag != VpnGateExitTag {
		t.Fatalf("empty group = %s/%s, want block/%s", empty.Type, empty.Tag, VpnGateExitTag)
	}
}

// The generated objects assembled into a minimal sing-box config must pass
// the core's own check: endpoint detouring through a warp-free warp
// endpoint, urltest group over it, route final at the group. Needs the
// with_openvpn build tag (the test profile in build-tags.sh has it).
func TestVpnGateObjectsCheckConfig(t *testing.T) {
	t.Setenv("SUI_DB_FOLDER", t.TempDir())
	node := model.VpnGateNode{
		Hostname: "vpn-example-jp-telecom", IP: "203.0.113.12", CountryShort: "JP",
		Tag: "vpngate-jp-1", OpenVPNConfig: vpnGateTestConfig(t, "203.0.113.12", ""),
	}
	endpoint, err := vpnGateEndpoint(node)
	if err != nil {
		t.Fatal(err)
	}
	endpointJSON, err := endpoint.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	group, err := vpnGateExitOutbound([]string{node.Tag})
	if err != nil {
		t.Fatal(err)
	}
	groupJSON, err := group.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	config := fmt.Sprintf(`{
		"log": {"level": "error"},
		"dns": {"servers": [{"type": "local", "tag": "local"}]},
		"endpoints": [{"type": "warp", "tag": "warp-free"}, %s],
		"outbounds": [%s, {"type": "direct", "tag": "direct"}],
		"route": {"final": "exit-vpngate", "default_domain_resolver": "local"}
	}`, endpointJSON, groupJSON)
	if err := core.NewCore().CheckConfig([]byte(config)); err != nil {
		t.Fatalf("CheckConfig: %v\nconfig: %s", err, config)
	}

	// The fail-closed block group checks too.
	block, err := vpnGateExitOutbound(nil)
	if err != nil {
		t.Fatal(err)
	}
	blockJSON, err := block.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	config = fmt.Sprintf(`{
		"log": {"level": "error"},
		"outbounds": [%s, {"type": "direct", "tag": "direct"}],
		"route": {"final": "exit-vpngate"}
	}`, blockJSON)
	if err := core.NewCore().CheckConfig([]byte(config)); err != nil {
		t.Fatalf("CheckConfig block group: %v", err)
	}
}

// initVpnGateTestDB points the panel database at a temp file with the
// pool table migrated (schema registration is the integrator's step, so
// the test migrates the model itself) and neutralises the core and the
// fetch for the refresh tests.
func initVpnGateTestDB(t *testing.T) {
	t.Helper()
	t.Setenv("SUI_DB_FOLDER", t.TempDir())
	if err := database.InitDB(filepath.Join(t.TempDir(), "test.db")); err != nil {
		t.Fatal(err)
	}
	if err := database.GetDB().AutoMigrate(&model.VpnGateNode{}); err != nil {
		t.Fatal(err)
	}
	oldCore, oldFetch := corePtr, vpnGateFetch
	corePtr = nil
	t.Cleanup(func() {
		corePtr = oldCore
		vpnGateFetch = oldFetch
	})
}

func TestVpnGateConfigRoundTripAndValidation(t *testing.T) {
	initVpnGateTestDB(t)
	service := &VpnGateService{}

	cfg, err := service.GetVpnGateConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Enabled || len(cfg.Countries) != 0 || cfg.Limit != 8 || cfg.RefreshHours != 6 {
		t.Fatalf("default config = %+v", cfg)
	}

	saved, err := service.SetVpnGateConfig(VpnGateConfig{
		Enabled: true, Countries: []string{"jp", "KR", "jp"}, Limit: 4, RefreshHours: 12,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(saved.Countries) != 2 || saved.Countries[0] != "JP" || saved.Countries[1] != "KR" {
		t.Fatalf("saved countries = %v", saved.Countries)
	}
	cfg, err = service.GetVpnGateConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Enabled || cfg.Limit != 4 || cfg.RefreshHours != 12 || len(cfg.Countries) != 2 {
		t.Fatalf("stored config = %+v", cfg)
	}

	for _, bad := range []VpnGateConfig{
		{Limit: 0, RefreshHours: 6},
		{Limit: 33, RefreshHours: 6},
		{Limit: 8, RefreshHours: 0},
		{Limit: 8, RefreshHours: 169},
		{Countries: []string{"JPN"}, Limit: 8, RefreshHours: 6},
		{Countries: []string{"J1"}, Limit: 8, RefreshHours: 6},
	} {
		if _, err := service.SetVpnGateConfig(bad); err == nil {
			t.Fatalf("invalid config %+v accepted", bad)
		}
	}
}

func TestRefreshVpnGateMaterializesAndKeepsPoolOnFailure(t *testing.T) {
	initVpnGateTestDB(t)
	service := &VpnGateService{}
	body := vpnGateFixtureCSV(t, vpnGateFixtureRows(t))
	vpnGateFetch = func(ctx context.Context) ([]byte, error) { return body, nil }

	if _, err := service.SetVpnGateConfig(VpnGateConfig{Enabled: true, Limit: 2, RefreshHours: 6}); err != nil {
		t.Fatal(err)
	}

	// No warp-free yet: pool stored, nothing materialised, note says why.
	status, err := service.RefreshVpnGate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if status.Total != 5 || len(status.Selected) != 2 || status.WarpFreePresent || status.Materialized {
		t.Fatalf("waiting status = %+v", status)
	}
	if !strings.Contains(status.Note, "waiting for warp-free") {
		t.Fatalf("waiting note = %q", status.Note)
	}
	if status.Countries["JP"] != 3 || status.Countries["KR"] != 1 || status.Countries["US"] != 1 {
		t.Fatalf("countries = %v", status.Countries)
	}
	if status.LastRefresh == 0 || status.LastError != "" {
		t.Fatalf("last_refresh/last_error = %d/%q", status.LastRefresh, status.LastError)
	}
	// The status must not leak config text.
	rawStatus, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawStatus), "BEGIN CERTIFICATE") || strings.Contains(string(rawStatus), "openvpn_config") {
		t.Fatalf("status leaks config: %s", rawStatus)
	}
	var endpointCount, exitCount int64
	database.GetDB().Model(&model.Endpoint{}).Count(&endpointCount)
	database.GetDB().Model(&model.Outbound{}).Where("tag = ?", VpnGateExitTag).Count(&exitCount)
	if endpointCount != 0 || exitCount != 0 {
		t.Fatalf("materialised while waiting: %d endpoints, %d exit groups", endpointCount, exitCount)
	}

	// With warp-free present the refresh materialises endpoints + group.
	warp := &model.Endpoint{Type: "warp-free", Tag: FreeNodeTag, Options: json.RawMessage(`{}`)}
	if err := database.GetDB().Create(warp).Error; err != nil {
		t.Fatal(err)
	}
	status, err = service.RefreshVpnGate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !status.WarpFreePresent || !status.Materialized || status.Note != "" {
		t.Fatalf("materialised status = %+v", status)
	}
	var endpoints []model.Endpoint
	if err := database.GetDB().Where("tag LIKE ?", vpnGateTagPrefix+"%").Find(&endpoints).Error; err != nil {
		t.Fatal(err)
	}
	if len(endpoints) != 2 {
		t.Fatalf("managed endpoints = %d, want 2", len(endpoints))
	}
	for _, endpoint := range endpoints {
		if endpoint.Type != "openvpn-client" || !vpnGateManagedEndpoint(endpoint) {
			t.Fatalf("endpoint = %+v", endpoint)
		}
	}
	var exit model.Outbound
	if err := database.GetDB().Where("tag = ?", VpnGateExitTag).First(&exit).Error; err != nil {
		t.Fatal(err)
	}
	if exit.Type != "urltest" || !strings.Contains(string(exit.Options), "vpngate-jp-1") {
		t.Fatalf("exit group = %s %s", exit.Type, exit.Options)
	}

	// An identical refresh keeps the stored objects (same row ids), so
	// it needs no core restart and drops no connections.
	endpointIDs := map[string]uint{}
	for _, endpoint := range endpoints {
		endpointIDs[endpoint.Tag] = endpoint.Id
	}
	status, err = service.RefreshVpnGate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	endpoints = nil
	if err := database.GetDB().Where("tag LIKE ?", vpnGateTagPrefix+"%").Find(&endpoints).Error; err != nil {
		t.Fatal(err)
	}
	if len(endpoints) != len(endpointIDs) {
		t.Fatalf("endpoints after identical refresh = %d", len(endpoints))
	}
	for _, endpoint := range endpoints {
		if endpointIDs[endpoint.Tag] != endpoint.Id {
			t.Fatalf("endpoint %s recreated by identical refresh: id %d -> %d",
				endpoint.Tag, endpointIDs[endpoint.Tag], endpoint.Id)
		}
	}
	lastRefresh := status.LastRefresh

	// A failed fetch keeps the pool and the materialised objects, and
	// records the error.
	vpnGateFetch = func(ctx context.Context) ([]byte, error) {
		return nil, errors.New("synthetic fetch failure")
	}
	status, err = service.RefreshVpnGate(context.Background())
	if err == nil {
		t.Fatal("failed fetch reported success")
	}
	if status.Total != 5 || len(status.Selected) != 2 || !status.Materialized {
		t.Fatalf("status after failed fetch = %+v", status)
	}
	if !strings.Contains(status.LastError, "synthetic fetch failure") || status.LastRefresh != lastRefresh {
		t.Fatalf("last_error/last_refresh after failure = %q/%d", status.LastError, status.LastRefresh)
	}
	database.GetDB().Model(&model.Endpoint{}).Where("tag LIKE ?", vpnGateTagPrefix+"%").Count(&endpointCount)
	if endpointCount != 2 {
		t.Fatalf("endpoints after failed fetch = %d, want 2", endpointCount)
	}

	// A foreign object holding a needed tag refuses the whole refresh:
	// pool and foreign object both stand.
	vpnGateFetch = func(ctx context.Context) ([]byte, error) { return body, nil }
	if err := database.GetDB().Where("tag = ?", "vpngate-jp-1").Delete(&model.Endpoint{}).Error; err != nil {
		t.Fatal(err)
	}
	foreign := &model.Outbound{Type: "direct", Tag: "vpngate-jp-1", Options: json.RawMessage(`{}`)}
	if err := database.GetDB().Create(foreign).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := service.RefreshVpnGate(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("refresh over foreign tag err = %v", err)
	}
	var poolCount int64
	database.GetDB().Model(&model.VpnGateNode{}).Count(&poolCount)
	if poolCount != 5 {
		t.Fatalf("pool rows after refused refresh = %d, want 5", poolCount)
	}
	if err := database.GetDB().Where("tag = ?", "vpngate-jp-1").Delete(&model.Outbound{}).Error; err != nil {
		t.Fatal(err)
	}

	// Disabling tears the exit down to block and removes the endpoints.
	if _, err := service.SetVpnGateConfig(VpnGateConfig{Enabled: false, Limit: 2, RefreshHours: 6}); err != nil {
		t.Fatal(err)
	}
	status, err = service.RefreshVpnGate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if status.Materialized || !strings.Contains(status.Note, "disabled") {
		t.Fatalf("disabled status = %+v", status)
	}
	database.GetDB().Model(&model.Endpoint{}).Where("tag LIKE ?", vpnGateTagPrefix+"%").Count(&endpointCount)
	if endpointCount != 0 {
		t.Fatalf("managed endpoints after disable = %d", endpointCount)
	}
	if err := database.GetDB().Where("tag = ?", VpnGateExitTag).First(&exit).Error; err != nil {
		t.Fatal(err)
	}
	if exit.Type != "block" {
		t.Fatalf("exit group after disable = %s, want block", exit.Type)
	}
}

func TestRefreshVpnGateEmptySelectionIsBlock(t *testing.T) {
	initVpnGateTestDB(t)
	service := &VpnGateService{}
	body := vpnGateFixtureCSV(t, vpnGateFixtureRows(t))
	vpnGateFetch = func(ctx context.Context) ([]byte, error) { return body, nil }

	warp := &model.Endpoint{Type: "warp-free", Tag: FreeNodeTag, Options: json.RawMessage(`{}`)}
	if err := database.GetDB().Create(warp).Error; err != nil {
		t.Fatal(err)
	}
	// No fixture node is in ZZ: selection is empty and the group is
	// block, never a direct fallback.
	if _, err := service.SetVpnGateConfig(VpnGateConfig{
		Enabled: true, Countries: []string{"ZZ"}, Limit: 8, RefreshHours: 6,
	}); err != nil {
		t.Fatal(err)
	}
	status, err := service.RefreshVpnGate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(status.Selected) != 0 || !status.Materialized {
		t.Fatalf("empty-selection status = %+v", status)
	}
	var exit model.Outbound
	if err := database.GetDB().Where("tag = ?", VpnGateExitTag).First(&exit).Error; err != nil {
		t.Fatal(err)
	}
	if exit.Type != "block" {
		t.Fatalf("exit group = %s, want block", exit.Type)
	}

	// Refresh-due: enabled and just refreshed is not due; a week later is.
	due, err := service.VpnGateRefreshDue(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if due {
		t.Fatal("refresh due immediately after a refresh")
	}
	due, err = service.VpnGateRefreshDue(time.Now().Add(7 * time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !due {
		t.Fatal("refresh not due 7 hours after the last one (interval 6h)")
	}
}
