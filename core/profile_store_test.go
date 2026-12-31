package core

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

func savedBinary(content string) *adapter.SavedBinary {
	return &adapter.SavedBinary{
		Content:     []byte(content),
		LastUpdated: time.Unix(1700000000, 0).UTC(),
		LastEtag:    "etag-" + content,
		URLHash:     []byte{1, 2, 3},
	}
}

// The contract the warp/masque/provider callers rely on: Load is nil when
// nothing is saved, Save overwrites, and what was saved is still there for a
// new store over the same file (a panel restart).
func TestProfileStoreSaveLoadOverwriteRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db", "profile-cache.json")
	store := newProfileStore(path)

	if got := store.load(ProfileWARP, "warp-free"); got != nil {
		t.Fatalf("load before save = %+v, want nil", got)
	}
	if err := store.save(ProfileWARP, "warp-free", savedBinary("first")); err != nil {
		t.Fatal(err)
	}
	got := store.load(ProfileWARP, "warp-free")
	if got == nil || string(got.Content) != "first" || got.LastEtag != "etag-first" {
		t.Fatalf("load after save = %+v", got)
	}
	if !got.LastUpdated.Equal(time.Unix(1700000000, 0).UTC()) {
		t.Fatalf("LastUpdated = %v", got.LastUpdated)
	}

	if err := store.save(ProfileWARP, "warp-free", savedBinary("second")); err != nil {
		t.Fatal(err)
	}
	if got := store.load(ProfileWARP, "warp-free"); got == nil || string(got.Content) != "second" {
		t.Fatalf("load after overwrite = %+v", got)
	}

	restarted := newProfileStore(path)
	if got := restarted.load(ProfileWARP, "warp-free"); got == nil || string(got.Content) != "second" {
		t.Fatalf("load after restart = %+v", got)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("profile file perm = %o, want 600 (it holds private keys)", perm)
	}
}

// The three kinds share one file but not one key space: the same tag in
// each kind is three entries. (The sing-box cache file keys all three, and
// rule-sets, by the bare tag in one bucket; this store must not.)
func TestProfileStoreKindsAreNamespaced(t *testing.T) {
	store := newProfileStore(filepath.Join(t.TempDir(), "profile-cache.json"))
	for kind, content := range map[ProfileKind]string{
		ProfileWARP:         "warp-profile",
		ProfileMASQUE:       "masque-profile",
		ProfileSubscription: "subscription",
	} {
		if err := store.save(kind, "warp-free", savedBinary(content)); err != nil {
			t.Fatal(err)
		}
	}
	for kind, content := range map[ProfileKind]string{
		ProfileWARP:         "warp-profile",
		ProfileMASQUE:       "masque-profile",
		ProfileSubscription: "subscription",
	} {
		if got := store.load(kind, "warp-free"); got == nil || string(got.Content) != content {
			t.Fatalf("load %s = %+v, want %q", kind, got, content)
		}
	}
	if got := store.load(ProfileWARP, "other-tag"); got != nil {
		t.Fatalf("load unknown tag = %+v, want nil", got)
	}
}

// Load hands out a copy: the remote provider mutates the loaded Content in
// place before saving it back, and that must not reach the stored entry.
func TestProfileStoreLoadReturnsCopy(t *testing.T) {
	store := newProfileStore(filepath.Join(t.TempDir(), "profile-cache.json"))
	if err := store.save(ProfileSubscription, "sub", savedBinary("original")); err != nil {
		t.Fatal(err)
	}
	got := store.load(ProfileSubscription, "sub")
	got.Content[0] = 'X'
	got.LastEtag = "mutated"
	again := store.load(ProfileSubscription, "sub")
	if string(again.Content) != "original" || again.LastEtag != "etag-original" {
		t.Fatalf("stored entry mutated through loaded copy: %+v", again)
	}

	// Save copies too: mutating the caller's binary afterwards changes
	// nothing.
	input := savedBinary("input")
	if err := store.save(ProfileWARP, "warp-free", input); err != nil {
		t.Fatal(err)
	}
	input.Content[0] = 'X'
	if got := store.load(ProfileWARP, "warp-free"); string(got.Content) != "input" {
		t.Fatalf("stored entry mutated through saved input: %q", got.Content)
	}
}

// Delete is the panel's re-register path: after it, Load is nil again, in
// this store and after a restart, and deleting twice is not an error.
func TestProfileStoreDelete(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profile-cache.json")
	store := newProfileStore(path)
	if err := store.delete(ProfileWARP, "warp-free"); err != nil {
		t.Fatalf("delete absent: %v", err)
	}
	if err := store.save(ProfileWARP, "warp-free", savedBinary("profile")); err != nil {
		t.Fatal(err)
	}
	if err := store.delete(ProfileWARP, "warp-free"); err != nil {
		t.Fatal(err)
	}
	if got := store.load(ProfileWARP, "warp-free"); got != nil {
		t.Fatalf("load after delete = %+v, want nil", got)
	}
	if got := newProfileStore(path).load(ProfileWARP, "warp-free"); got != nil {
		t.Fatalf("load after delete and restart = %+v, want nil", got)
	}
}

// A corrupt file must not wedge the store: Load answers nil (the core
// re-registers) and the next Save replaces the file.
func TestProfileStoreCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profile-cache.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := newProfileStore(path)
	if got := store.load(ProfileWARP, "warp-free"); got != nil {
		t.Fatalf("load corrupt = %+v, want nil", got)
	}
	if err := store.save(ProfileWARP, "warp-free", savedBinary("fresh")); err != nil {
		t.Fatal(err)
	}
	if got := newProfileStore(path).load(ProfileWARP, "warp-free"); got == nil || string(got.Content) != "fresh" {
		t.Fatalf("load after replacing corrupt file = %+v", got)
	}
}

// ruleSetMemory is the CacheFile the box registers when the config enables
// none: its Store* gates are on and its Load/Save reach the profile store,
// including through a routing-generation fork.
func TestRuleSetMemoryProfilePersistence(t *testing.T) {
	store := newProfileStore(filepath.Join(t.TempDir(), "profile-cache.json"))
	memory := &ruleSetMemory{sets: make(map[string]*adapter.SavedBinary), profiles: store}

	if !memory.StoreWARPConfig() || !memory.StoreMASQUEConfig() || !memory.StoreSubscriptions() {
		t.Fatal("Store* gates must be on, or the core re-registers every start")
	}
	if got := memory.LoadWARPConfig("warp-free"); got != nil {
		t.Fatalf("LoadWARPConfig before save = %+v, want nil", got)
	}
	if err := memory.SaveWARPConfig("warp-free", savedBinary("warp")); err != nil {
		t.Fatal(err)
	}
	if err := memory.SaveMASQUEConfig("warp-free", savedBinary("masque")); err != nil {
		t.Fatal(err)
	}
	if err := memory.SaveSubscription("warp-free", savedBinary("sub")); err != nil {
		t.Fatal(err)
	}

	fork := memory.fork(map[string]bool{})
	if got := fork.LoadWARPConfig("warp-free"); got == nil || string(got.Content) != "warp" {
		t.Fatalf("fork LoadWARPConfig = %+v", got)
	}
	if got := fork.LoadMASQUEConfig("warp-free"); got == nil || string(got.Content) != "masque" {
		t.Fatalf("fork LoadMASQUEConfig = %+v", got)
	}
	if got := fork.LoadSubscription("warp-free"); got == nil || string(got.Content) != "sub" {
		t.Fatalf("fork LoadSubscription = %+v", got)
	}
	// A save through the fork is a registration already made with
	// Cloudflare: the parent generation sees it too.
	if err := fork.SaveWARPConfig("warp-free", savedBinary("warp-2")); err != nil {
		t.Fatal(err)
	}
	if got := memory.LoadWARPConfig("warp-free"); got == nil || string(got.Content) != "warp-2" {
		t.Fatalf("parent LoadWARPConfig after fork save = %+v", got)
	}
}
