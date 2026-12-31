package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/alireza0/s-ui/config"
	"github.com/alireza0/s-ui/logger"

	"github.com/sagernet/sing-box/adapter"
)

// The extended core keeps three kinds of saved binary in its cache file
// (adapter.CacheFile in sing-box-extended, adapter/experimental.go):
//
//   - WARP endpoint profiles (protocol/warp/endpoint.go): on start, when
//     StoreWARPConfig() is true and the profile is not marked recreate, the
//     endpoint loads LoadWARPConfig(tag) and unmarshals Content as its
//     registration config (private key, interface addresses, peers). With no
//     saved profile it registers a fresh Cloudflare account and calls
//     SaveWARPConfig(tag, ...) with the result. The Save error is ignored by
//     the caller.
//   - MASQUE outbound profiles (protocol/masque/outbound.go): same shape via
//     StoreMASQUEConfig/LoadMASQUEConfig/SaveMASQUEConfig; Content is the
//     enrolled device config (EC private key, endpoints, device id, token).
//   - Remote provider subscriptions (provider/remote/provider.go): gated by
//     StoreSubscriptions(); LoadSubscription(tag) restores the last fetched
//     outbound list (Content, LastUpdated, LastEtag), SaveSubscription
//     overwrites it after a fetch. The caller mutates the loaded Content in
//     place before saving it back, so Load must hand out a copy.
//
// Load returns nil when nothing is saved; Save overwrites any previous entry
// for the tag. The interface has no delete: a profile is recreated by
// removing it here (DeleteProfile) or by the recreate flag in the config.
//
// The panel normally runs without experimental.cache_file, so without this
// store the box has no CacheFile at all and every core start registers a new
// WARP/MASQUE account. profileStore persists the three kinds to one JSON file
// beside the panel database. It is deliberately not the sing-box cache file:
// that file is opt-in, keyed by tag alone in a bucket shared with rule-sets
// (experimental/cachefile/cache.go stores all three kinds and rule-sets under
// the bare tag), and its store_* flags default to off, which would silently
// drop the profiles again. Keys here are namespaced by kind.
//
// The file holds private keys and access tokens, so it is written 0600 via a
// temporary file and rename, the same directory as the panel database
// (config.GetDBFolderPath, honouring SUI_DB_FOLDER).

// ProfileKind names one of the three saved-binary kinds.
type ProfileKind string

const (
	ProfileWARP         ProfileKind = "warp"
	ProfileMASQUE       ProfileKind = "masque"
	ProfileSubscription ProfileKind = "subscription"
)

// profileStoreFile is the on-disk shape: namespaced key to saved binary.
// Content and URLHash are base64 in JSON, as encoding/json encodes []byte.
type profileStoreFile struct {
	Entries map[string]*profileStoreEntry `json:"entries"`
}

type profileStoreEntry struct {
	Content     []byte    `json:"content"`
	LastUpdated time.Time `json:"last_updated"`
	LastEtag    string    `json:"last_etag,omitempty"`
	URLHash     []byte    `json:"url_hash,omitempty"`
}

type profileStore struct {
	path string

	access  sync.Mutex
	loaded  bool
	entries map[string]*adapter.SavedBinary
}

func newProfileStore(path string) *profileStore {
	return &profileStore{path: path, entries: make(map[string]*adapter.SavedBinary)}
}

// The default store is shared by every box and routing generation: profiles
// belong to the panel, not to one generation, and a discarded generation
// must not take a registration it already made with Cloudflare down with it.
// The path is re-derived on each call so SUI_DB_FOLDER changes (tests, a
// relocated database folder) are honoured; a different path is a different
// store.
var (
	defaultProfileStoreMu    sync.Mutex
	defaultProfileStoreCache *profileStore
)

func defaultProfileStore() *profileStore {
	path := filepath.Join(config.GetDBFolderPath(), "profile-cache.json")
	defaultProfileStoreMu.Lock()
	defer defaultProfileStoreMu.Unlock()
	if defaultProfileStoreCache == nil || defaultProfileStoreCache.path != path {
		defaultProfileStoreCache = newProfileStore(path)
	}
	return defaultProfileStoreCache
}

func profileKey(kind ProfileKind, tag string) string {
	return string(kind) + "/" + tag
}

// loadLocked reads the file once. A missing file is an empty store. A file
// that cannot be parsed is treated as empty too -- the core then registers
// fresh profiles and the next save replaces it -- but it is logged, because
// silently re-registering on every start is exactly the failure this store
// exists to prevent.
func (s *profileStore) loadLocked() {
	if s.loaded {
		return
	}
	s.loaded = true
	data, err := os.ReadFile(s.path)
	if err != nil {
		if !os.IsNotExist(err) {
			logger.Warning("profile store: read ", s.path, ": ", err)
		}
		return
	}
	var file profileStoreFile
	if err := json.Unmarshal(data, &file); err != nil {
		logger.Warning("profile store: parse ", s.path, ": ", err, "; starting empty")
		return
	}
	for key, entry := range file.Entries {
		if entry == nil {
			continue
		}
		s.entries[key] = &adapter.SavedBinary{
			Content:     entry.Content,
			LastUpdated: entry.LastUpdated,
			LastEtag:    entry.LastEtag,
			URLHash:     entry.URLHash,
		}
	}
}

// persistLocked writes the whole store atomically. The caller holds access
// and has already applied its change to entries; on error the caller undoes
// the change so memory never claims a profile the disk does not hold.
func (s *profileStore) persistLocked() error {
	file := profileStoreFile{Entries: make(map[string]*profileStoreEntry, len(s.entries))}
	for key, saved := range s.entries {
		file.Entries[key] = &profileStoreEntry{
			Content:     saved.Content,
			LastUpdated: saved.LastUpdated,
			LastEtag:    saved.LastEtag,
			URLHash:     saved.URLHash,
		}
	}
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".profile-cache-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, s.path)
}

func copySavedBinary(saved *adapter.SavedBinary) *adapter.SavedBinary {
	if saved == nil {
		return nil
	}
	copied := *saved
	copied.Content = append([]byte(nil), saved.Content...)
	copied.URLHash = append([]byte(nil), saved.URLHash...)
	return &copied
}

// load returns a copy of the saved binary for kind/tag, or nil when there is
// none -- the exact contract the warp/masque/provider callers check.
func (s *profileStore) load(kind ProfileKind, tag string) *adapter.SavedBinary {
	s.access.Lock()
	defer s.access.Unlock()
	s.loadLocked()
	return copySavedBinary(s.entries[profileKey(kind, tag)])
}

// save overwrites the entry for kind/tag and persists it before returning,
// so a profile registered at core start survives a panel restart even if the
// core is killed right after.
func (s *profileStore) save(kind ProfileKind, tag string, saved *adapter.SavedBinary) error {
	if saved == nil {
		return os.ErrInvalid
	}
	s.access.Lock()
	defer s.access.Unlock()
	s.loadLocked()
	key := profileKey(kind, tag)
	old, existed := s.entries[key]
	s.entries[key] = copySavedBinary(saved)
	if err := s.persistLocked(); err != nil {
		if existed {
			s.entries[key] = old
		} else {
			delete(s.entries, key)
		}
		logger.Warning("profile store: save ", key, ": ", err)
		return err
	}
	return nil
}

// delete removes the entry for kind/tag. Deleting what is not there is not
// an error. The CacheFile interface has no delete; this is for the panel's
// re-register action, which removes the profile so the next core start
// registers a fresh account and saves it back.
func (s *profileStore) delete(kind ProfileKind, tag string) error {
	s.access.Lock()
	defer s.access.Unlock()
	s.loadLocked()
	key := profileKey(kind, tag)
	old, existed := s.entries[key]
	if !existed {
		return nil
	}
	delete(s.entries, key)
	if err := s.persistLocked(); err != nil {
		s.entries[key] = old
		logger.Warning("profile store: delete ", key, ": ", err)
		return err
	}
	return nil
}

// LoadProfile returns the saved profile for kind/tag from the default store,
// or nil. The panel reads it to report registration state and a summary; the
// Content of a WARP/MASQUE profile contains private keys and must not be
// handed to the frontend as-is.
func LoadProfile(kind ProfileKind, tag string) *adapter.SavedBinary {
	return defaultProfileStore().load(kind, tag)
}

// DeleteProfile removes the saved profile for kind/tag from the default
// store, so the next core start registers a fresh account.
func DeleteProfile(kind ProfileKind, tag string) error {
	return defaultProfileStore().delete(kind, tag)
}

// profileCacheFile wraps a real sing-box cache file (enabled by the operator
// in experimental.cache_file) and answers the three profile kinds from the
// panel store instead. Everything else -- fake-IP, DNS cache, rule-sets,
// clash mode -- is the wrapped file's, unchanged. Without the wrapper the
// cache file's store_warp_config/store_masque_config/store_subscriptions
// flags (all default off) would decide whether free-node profiles persist,
// and turning the cache file on would silently start re-registering.
type profileCacheFile struct {
	adapter.CacheFile
	profiles *profileStore
}

var _ adapter.CacheFile = (*profileCacheFile)(nil)

func (c *profileCacheFile) StoreWARPConfig() bool   { return true }
func (c *profileCacheFile) StoreMASQUEConfig() bool { return true }
func (c *profileCacheFile) StoreSubscriptions() bool {
	return true
}
func (c *profileCacheFile) LoadWARPConfig(tag string) *adapter.SavedBinary {
	return c.profiles.load(ProfileWARP, tag)
}
func (c *profileCacheFile) SaveWARPConfig(tag string, set *adapter.SavedBinary) error {
	return c.profiles.save(ProfileWARP, tag, set)
}
func (c *profileCacheFile) LoadMASQUEConfig(tag string) *adapter.SavedBinary {
	return c.profiles.load(ProfileMASQUE, tag)
}
func (c *profileCacheFile) SaveMASQUEConfig(tag string, set *adapter.SavedBinary) error {
	return c.profiles.save(ProfileMASQUE, tag, set)
}
func (c *profileCacheFile) LoadSubscription(tag string) *adapter.SavedBinary {
	return c.profiles.load(ProfileSubscription, tag)
}
func (c *profileCacheFile) SaveSubscription(tag string, sub *adapter.SavedBinary) error {
	return c.profiles.save(ProfileSubscription, tag, sub)
}
