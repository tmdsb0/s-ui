package service

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
)

func TestParseFreeNodeMode(t *testing.T) {
	for _, mode := range []string{"wg", "awg", "masque-h3", "masque-h2"} {
		if _, err := ParseFreeNodeMode(mode); err != nil {
			t.Fatalf("ParseFreeNodeMode(%q): %v", mode, err)
		}
	}
	for _, mode := range []string{"", "masque", "wireguard", "WG"} {
		if _, err := ParseFreeNodeMode(mode); err == nil {
			t.Fatalf("ParseFreeNodeMode(%q) accepted", mode)
		}
	}
}

// The object behind the tag per mode: wg/awg are the warp endpoint (stored
// as warp-free, marshalled as warp), masque modes are a masque outbound
// differing only in use_http2.
func TestFreeNodeObjectPerMode(t *testing.T) {
	endpoint, outbound, err := freeNodeObject(FreeNodeWG)
	if err != nil {
		t.Fatal(err)
	}
	if outbound != nil || endpoint.Type != "warp-free" || endpoint.Tag != FreeNodeTag {
		t.Fatalf("wg object = %+v / %+v", endpoint, outbound)
	}
	raw, err := endpoint.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var marshalled map[string]interface{}
	if err := json.Unmarshal(raw, &marshalled); err != nil {
		t.Fatal(err)
	}
	if marshalled["type"] != "warp" || marshalled["tag"] != FreeNodeTag {
		t.Fatalf("wg endpoint marshals to %s, want type warp", raw)
	}

	endpoint, outbound, err = freeNodeObject(FreeNodeAWG)
	if err != nil {
		t.Fatal(err)
	}
	if outbound != nil || endpoint.Type != "warp-free" {
		t.Fatalf("awg object = %+v / %+v", endpoint, outbound)
	}
	var awgOptions struct {
		Amnezia map[string]interface{} `json:"amnezia"`
	}
	if err := json.Unmarshal(endpoint.Options, &awgOptions); err != nil {
		t.Fatal(err)
	}
	if err := validateAmneziaJunk(awgOptions.Amnezia); err != nil {
		t.Fatalf("generated amnezia params invalid: %v (%v)", err, awgOptions.Amnezia)
	}
	jc := awgOptions.Amnezia["jc"].(float64)
	jmin := awgOptions.Amnezia["jmin"].(float64)
	jmax := awgOptions.Amnezia["jmax"].(float64)
	if jc < 3 || jc > 6 || jmin < 40 || jmin > 89 || jmax < jmin+50 || jmax > jmin+250 {
		t.Fatalf("amnezia params outside the Balanced distribution: jc=%v jmin=%v jmax=%v", jc, jmin, jmax)
	}
	// WARPAmnezia has no s1-s4/h1-h4; generating them would be silently
	// ignored by the kernel and mislead the operator.
	for _, key := range []string{"s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "header_protection_key"} {
		if _, present := awgOptions.Amnezia[key]; present {
			t.Fatalf("awg options carry %s, which a warp endpoint does not have", key)
		}
	}

	for mode, wantHTTP2 := range map[FreeNodeMode]bool{FreeNodeMasqueH3: false, FreeNodeMasqueH2: true} {
		endpoint, outbound, err = freeNodeObject(mode)
		if err != nil {
			t.Fatal(err)
		}
		if endpoint != nil || outbound.Type != "masque" || outbound.Tag != FreeNodeTag {
			t.Fatalf("%s object = %+v / %+v", mode, endpoint, outbound)
		}
		var options struct {
			UseHTTP2 bool `json:"use_http2"`
		}
		if err := json.Unmarshal(outbound.Options, &options); err != nil {
			t.Fatal(err)
		}
		if options.UseHTTP2 != wantHTTP2 {
			t.Fatalf("%s use_http2 = %v, want %v", mode, options.UseHTTP2, wantHTTP2)
		}
	}
}

func TestFreeNodeModeOf(t *testing.T) {
	cases := []struct {
		endpoint *model.Endpoint
		outbound *model.Outbound
		want     FreeNodeMode
		wantErr  bool
	}{
		{nil, nil, "", false},
		{&model.Endpoint{Type: "warp-free", Tag: FreeNodeTag, Options: json.RawMessage(`{}`)}, nil, FreeNodeWG, false},
		{&model.Endpoint{Type: "warp-free", Tag: FreeNodeTag, Options: json.RawMessage(`{"amnezia":{"jc":4,"jmin":50,"jmax":120}}`)}, nil, FreeNodeAWG, false},
		{nil, &model.Outbound{Type: "masque", Tag: FreeNodeTag, Options: json.RawMessage(`{}`)}, FreeNodeMasqueH3, false},
		{nil, &model.Outbound{Type: "masque", Tag: FreeNodeTag, Options: json.RawMessage(`{"use_http2":true}`)}, FreeNodeMasqueH2, false},
		// A foreign object holding the tag is not the free node.
		{&model.Endpoint{Type: "wireguard", Tag: FreeNodeTag}, nil, "", true},
		{nil, &model.Outbound{Type: "direct", Tag: FreeNodeTag}, "", true},
		{&model.Endpoint{Type: "warp-free", Tag: FreeNodeTag}, &model.Outbound{Type: "masque", Tag: FreeNodeTag}, "", true},
	}
	for i, tc := range cases {
		mode, err := freeNodeModeOf(tc.endpoint, tc.outbound)
		if tc.wantErr && err == nil {
			t.Fatalf("case %d: want error, got mode %q", i, mode)
		}
		if !tc.wantErr && (err != nil || mode != tc.want) {
			t.Fatalf("case %d: mode = %q, err = %v, want %q", i, mode, err, tc.want)
		}
	}
}

// Storing a mode replaces the object behind the tag (endpoint <-> outbound
// included) and the status derives the mode back from what is stored. The
// profile store is pointed at a temp dir so registration state is empty and
// nothing touches the real panel database folder.
func TestStoreFreeNodeModeAndStatus(t *testing.T) {
	t.Setenv("SUI_DB_FOLDER", t.TempDir())
	if err := database.InitDB(filepath.Join(t.TempDir(), "test.db")); err != nil {
		t.Fatal(err)
	}
	service := &FreeNodeService{}

	status, err := service.GetFreeNodeStatus()
	if err != nil {
		t.Fatal(err)
	}
	if status.Mode != "" || status.Registered || status.WarpRegistered || status.MasqueRegistered {
		t.Fatalf("empty status = %+v", status)
	}

	for _, mode := range []FreeNodeMode{FreeNodeWG, FreeNodeMasqueH2, FreeNodeAWG, FreeNodeMasqueH3} {
		if err := storeFreeNodeMode(mode); err != nil {
			t.Fatalf("store %s: %v", mode, err)
		}
		status, err = service.GetFreeNodeStatus()
		if err != nil {
			t.Fatal(err)
		}
		if status.Mode != string(mode) {
			t.Fatalf("after storing %s, status mode = %q", mode, status.Mode)
		}
		if status.Registered {
			t.Fatalf("after storing %s, registered with no profile saved", mode)
		}
		endpoint, outbound, err := freeNodeObjects(database.GetDB())
		if err != nil {
			t.Fatal(err)
		}
		if mode.isEndpoint() && (endpoint == nil || outbound != nil) {
			t.Fatalf("%s stored as endpoint=%+v outbound=%+v", mode, endpoint, outbound)
		}
		if !mode.isEndpoint() && (outbound == nil || endpoint != nil) {
			t.Fatalf("%s stored as endpoint=%+v outbound=%+v", mode, endpoint, outbound)
		}
	}

	// A foreign object holding the tag is refused, not overwritten.
	db := database.GetDB()
	if err := db.Where("tag = ?", FreeNodeTag).Delete(model.Outbound{}).Error; err != nil {
		t.Fatal(err)
	}
	foreign := &model.Outbound{Type: "direct", Tag: FreeNodeTag, Options: json.RawMessage(`{}`)}
	if err := db.Create(foreign).Error; err != nil {
		t.Fatal(err)
	}
	if err := storeFreeNodeMode(FreeNodeWG); err == nil || !strings.Contains(err.Error(), "not the free node") {
		t.Fatalf("store over foreign object err = %v", err)
	}
}
