package artifact

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"jms2c/internal/store"
)

// Manager manages artifact files backed by a Store and the database.
type Manager struct {
	root     string
	local    *LocalStore
	db       *store.Store
	keep     int
	resolver *Resolver
	cache    *Cache

	backendName  string
	logger       *slog.Logger
	fallbackHook func(FallbackInfo)
	fallbacks    atomic.Int64
}

// FallbackInfo describes one successful read from the read_fallback backend.
type FallbackInfo struct {
	VersionID int64
	Key       string
	Backend   string
	Fallback  string
}

// New creates a Manager using the v0.5 local backend rooted at root. It keeps
// the existing call sites and tests unchanged.
func New(root string, db *store.Store, keep int) *Manager {
	if keep < 1 {
		keep = 1
	}
	local := NewLocalStore(root)
	return &Manager{
		root:        root,
		local:       local,
		db:          db,
		keep:        keep,
		resolver:    NewResolver(local, nil),
		backendName: local.Name(),
		logger:      slog.Default(),
	}
}

// NewWithStores creates a Manager for the configured backends. primary is the
// write backend; fallback is optional and read-only. backendName defaults to
// primary.Name() when empty.
func NewWithStores(st *store.Store, primary Store, fallback Store, keep int, cache *Cache, backendName string) *Manager {
	if keep < 1 {
		keep = 1
	}
	name := backendName
	if name == "" && primary != nil {
		name = primary.Name()
	}
	m := &Manager{
		db:          st,
		keep:        keep,
		resolver:    NewResolver(primary, fallback),
		cache:       cache,
		backendName: name,
		logger:      slog.Default(),
	}
	if local, ok := primary.(*LocalStore); ok {
		m.root = local.Root()
		m.local = local
	} else if local, ok := fallback.(*LocalStore); ok {
		m.root = local.Root()
		m.local = local
	}
	return m
}

// SetLogger overrides the diagnostics logger used for fallback warnings.
func (m *Manager) SetLogger(l *slog.Logger) {
	if l != nil {
		m.logger = l
	}
}

// SetFallbackHook installs an optional callback for metrics/tests. It is called
// after a successful fallback read and after the warning is logged.
func (m *Manager) SetFallbackHook(fn func(FallbackInfo)) { m.fallbackHook = fn }

// FallbackCount returns the number of successful fallback reads since start.
func (m *Manager) FallbackCount() int64 { return m.fallbacks.Load() }

// BackendName is the backend new versions are written to.
func (m *Manager) BackendName() string { return m.backendName }

// Cache returns the configured cache, possibly nil.
func (m *Manager) Cache() *Cache { return m.cache }

// Init creates the local root directories with 0700 permissions, removes stale
// temporary files and prepares the cache directory.
func (m *Manager) Init() error {
	seen := make(map[string]bool)
	for _, st := range []Store{m.resolver.Primary(), m.resolver.Fallback()} {
		local, ok := st.(*LocalStore)
		if !ok || seen[local.Root()] {
			continue
		}
		seen[local.Root()] = true
		if err := local.Init(); err != nil {
			return err
		}
	}
	if m.cache != nil && m.cache.Enabled() {
		_ = m.cache.ensureDir()
	}
	if m.root != "" && len(seen) == 0 {
		if err := os.MkdirAll(m.root, 0o700); err != nil {
			return fmt.Errorf("mkdir root: %w", err)
		}
	}
	return nil
}

// FilePath returns the local filesystem path for the given version. It remains
// available for local deployments and job node-diff rendering. When the manager
// has no local backend it returns an empty string.
func (m *Manager) FilePath(v *store.ArtifactVersion) string {
	if v == nil {
		return ""
	}
	key := versionObjectKey(v)
	if key == "" {
		return ""
	}
	if m.local != nil {
		path, err := m.local.DiskPath(key)
		if err != nil {
			return ""
		}
		return path
	}
	if m.root == "" {
		return ""
	}
	return filepath.Join(m.root, key)
}

// versionObjectKey prefers the R3 storage_ref and falls back to the legacy
// storage_key (and finally sha256) for rows awaiting backfill.
func versionObjectKey(v *store.ArtifactVersion) string {
	if v == nil {
		return ""
	}
	if v.StorageRef != nil && v.StorageRef.Key != "" {
		return v.StorageRef.Key
	}
	if v.StorageKey != "" {
		return v.StorageKey
	}
	return v.SHA256
}

func (m *Manager) versionBackend(ctx context.Context, versionID int64) (string, error) {
	backend, err := m.db.ArtifactVersionBackend(ctx, versionID)
	if err != nil {
		return "", err
	}
	if backend == "" {
		backend = "local"
	}
	return backend, nil
}

// versionRef resolves the authoritative reference for a version. Legacy rows
// without a usable storage_ref are mapped to the same content-addressed key
// rule, so reads keep working before the startup backfill runs.
func (m *Manager) versionRef(ctx context.Context, v *store.ArtifactVersion) (store.StorageRef, error) {
	if v == nil {
		return store.StorageRef{}, errors.New("artifact: nil version")
	}
	if v.StorageRef != nil && v.StorageRef.Key != "" && v.StorageRef.Backend != "" {
		return *v.StorageRef, nil
	}
	backend, err := m.versionBackend(ctx, v.ID)
	if err != nil {
		return store.StorageRef{}, err
	}
	key := v.StorageKey
	if key == "" {
		key = v.SHA256
	}
	if key == "" {
		return store.StorageRef{}, errors.New("artifact: version has no storage key")
	}
	if _, parseErr := parseObjectKey(key); parseErr != nil {
		return store.StorageRef{}, fmt.Errorf("artifact: legacy key %q: %w", key, parseErr)
	}
	if st := m.resolver.Store(backend); st != nil {
		if builder, ok := st.(interface{ RefKey(string) string }); ok {
			key = builder.RefKey(key)
		}
	}
	return store.StorageRef{
		Backend: backend,
		Key:     key,
		SHA256:  v.SHA256,
		Size:    v.Size,
	}, nil
}

// newStorageRef builds the canonical reference for a freshly written object.
// The store key is always "artifacts/<sha>"; only the backend-specific
// reference prefix differs (S3 adds storage.s3.prefix).
func (m *Manager) newStorageRef(backend, hash string, size int64, contentType string) *store.StorageRef {
	key := "artifacts/" + hash
	if st := m.resolver.Store(backend); st != nil {
		if builder, ok := st.(interface{ RefKey(string) string }); ok {
			key = builder.RefKey(hash)
		}
	}
	return &store.StorageRef{
		Backend:     backend,
		Key:         key,
		SHA256:      hash,
		Size:        size,
		ContentType: contentType,
	}
}

// Publish writes the artifact data through the configured primary Store and
// updates the current version in the database. It returns the version, a
// boolean indicating whether the current version changed, and any error.
func (m *Manager) Publish(ctx context.Context, artifact *store.Artifact, data []byte, summary map[string]any, runID *int64) (*store.ArtifactVersion, bool, error) {
	if artifact == nil {
		return nil, false, errors.New("artifact: nil artifact")
	}
	if m.resolver.Primary() == nil {
		return nil, false, errors.New("artifact: no primary store configured")
	}
	hash := sha256Of(data)
	size := int64(len(data))
	backend := m.backendName
	if backend == "" {
		backend = m.resolver.Primary().Name()
	}
	contentType := artifact.ContentType
	// Content addressing keeps one canonical Store key for both backends; the
	// backend applies its own prefix/path. storage_key keeps the legacy hash.
	storeKey := "artifacts/" + hash
	newRef := m.newStorageRef(backend, hash, size, contentType)

	summaryJSON, err := json.Marshal(summary)
	if err != nil {
		return nil, false, fmt.Errorf("marshal summary: %w", err)
	}

	existing, err := m.db.Artifacts().VersionByHash(ctx, artifact.ID, hash)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, false, fmt.Errorf("lookup version by hash: %w", err)
	}

	if existing != nil {
		current, err := m.db.Artifacts().CurrentVersion(ctx, artifact.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, false, fmt.Errorf("lookup current version: %w", err)
		}

		existingRef, err := m.versionRef(ctx, existing)
		if err != nil {
			return nil, false, fmt.Errorf("resolve version storage_ref: %w", err)
		}
		existingBackend := existingRef.Backend
		needUpload := existingBackend != backend
		if !needUpload {
			info, statErr := m.resolver.Primary().Stat(ctx, storeKey)
			switch {
			case statErr == nil:
				needUpload = info.Size != size
			case errors.Is(statErr, ErrNotFound):
				needUpload = true
			default:
				return nil, false, statErr
			}
		}
		if needUpload {
			if _, err := m.resolver.Primary().Put(ctx, storeKey, bytes.NewReader(data), size, contentType); err != nil {
				return nil, false, err
			}
		}

		changed := current == nil || current.ID != existing.ID
		backendChanged := existingBackend != backend
		refChanged := existing.StorageRef == nil || *existing.StorageRef != *newRef
		summaryChanged := string(summaryJSON) != existing.SummaryJSON
		if backendChanged || refChanged || changed || summaryChanged {
			err = m.db.InTx(ctx, func(tx *store.Tx) error {
				if backendChanged {
					if err := tx.SetArtifactVersionBackend(ctx, existing.ID, backend); err != nil {
						return fmt.Errorf("update version backend: %w", err)
					}
				}
				if refChanged {
					if err := tx.SetArtifactVersionStorageRef(ctx, existing.ID, newRef); err != nil {
						return fmt.Errorf("update version storage_ref: %w", err)
					}
				}
				if changed {
					if err := tx.Artifacts().SetCurrent(ctx, artifact.ID, existing.ID); err != nil {
						return fmt.Errorf("set current: %w", err)
					}
				}
				if summaryChanged {
					if err := tx.Artifacts().UpdateVersionSummary(ctx, existing.ID, string(summaryJSON)); err != nil {
						return fmt.Errorf("update version summary: %w", err)
					}
				}
				return nil
			})
			if err != nil {
				return nil, false, err
			}
		}
		if refChanged {
			existing.StorageRef = newRef
		}
		m.writeThroughCache(storeKey, data, backend)
		return existing, changed, nil
	}

	// New hash: upload first so a failed PUT leaves the current version alone.
	if _, err := m.resolver.Primary().Put(ctx, storeKey, bytes.NewReader(data), size, contentType); err != nil {
		return nil, false, err
	}

	var version *store.ArtifactVersion
	err = m.db.InTx(ctx, func(tx *store.Tx) error {
		v := &store.ArtifactVersion{
			ArtifactID:  artifact.ID,
			RunID:       runID,
			SHA256:      hash,
			Size:        size,
			StorageKey:  hash,
			StorageRef:  newRef,
			SummaryJSON: string(summaryJSON),
			CreatedAt:   time.Now().Unix(),
		}
		if _, err := tx.Artifacts().CreateVersion(ctx, v); err != nil {
			return fmt.Errorf("create version: %w", err)
		}
		if err := tx.SetArtifactVersionBackend(ctx, v.ID, backend); err != nil {
			return fmt.Errorf("set version backend: %w", err)
		}
		if err := tx.Artifacts().SetCurrent(ctx, artifact.ID, v.ID); err != nil {
			return fmt.Errorf("set current: %w", err)
		}
		version = v
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	m.writeThroughCache(storeKey, data, backend)
	return version, true, nil
}

func (m *Manager) writeThroughCache(key string, data []byte, backend string) {
	if m.cache == nil || !m.cache.Enabled() || backend != "s3" {
		return
	}
	if err := m.cache.Write(key, bytes.NewReader(data), int64(len(data))); err != nil && m.logger != nil {
		m.logger.Debug("artifact cache write-through failed", "key", key, "error", err)
	}
}

// OpenVersion opens the complete object for v using the backend recorded on
// the version and the optional read fallback.
func (m *Manager) OpenVersion(ctx context.Context, v *store.ArtifactVersion) (io.ReadCloser, error) {
	return m.OpenVersionRange(ctx, v, -1, -1)
}

// OpenVersionRange opens offset/length from v's backend, using the cache for
// S3 full reads and the read_fallback backend when the object is missing.
func (m *Manager) OpenVersionRange(ctx context.Context, v *store.ArtifactVersion, offset, length int64) (io.ReadCloser, error) {
	if v == nil {
		return nil, errors.New("artifact: nil version")
	}
	if m.db == nil {
		return nil, errors.New("artifact: nil database")
	}
	ref, err := m.versionRef(ctx, v)
	if err != nil {
		return nil, fmt.Errorf("resolve version storage_ref: %w", err)
	}
	target := m.resolver.Store(ref.Backend)
	if target == nil {
		target = m.resolver.Primary()
	}
	if target == nil {
		return nil, errors.New("artifact: no store configured")
	}
	reader, err := m.openFrom(ctx, target, ref, offset, length)
	if err == nil {
		return reader, nil
	}
	if !errors.Is(err, ErrNotFound) || m.resolver.Fallback() == nil || target == m.resolver.Fallback() {
		return nil, err
	}
	fallback := m.resolver.Fallback()
	reader, fallbackErr := m.openFrom(ctx, fallback, ref, offset, length)
	if fallbackErr != nil {
		if errors.Is(fallbackErr, ErrNotFound) {
			return nil, err
		}
		return nil, fallbackErr
	}
	m.recordFallback(v, ref, target, fallback)
	return reader, nil
}

func (m *Manager) openFrom(ctx context.Context, st Store, ref store.StorageRef, offset, length int64) (io.ReadCloser, error) {
	if m.cache != nil && m.cache.Enabled() && st.Name() == "s3" {
		return m.cache.OpenRange(ctx, st, ref.Key, ref.Size, offset, length)
	}
	return st.Open(ctx, ref.Key, offset, length)
}

func (m *Manager) recordFallback(v *store.ArtifactVersion, ref store.StorageRef, target, fallback Store) {
	info := FallbackInfo{
		VersionID: v.ID,
		Key:       ref.Key,
		Backend:   target.Name(),
		Fallback:  fallback.Name(),
	}
	m.fallbacks.Add(1)
	if m.logger != nil {
		m.logger.Warn("artifact read fell back to secondary backend",
			"version_id", info.VersionID, "key", info.Key,
			"backend", info.Backend, "fallback", info.Fallback)
	}
	if m.fallbackHook != nil {
		m.fallbackHook(info)
	}
}

// StatVersion returns metadata for v from its recorded backend, with the same
// read-fallback rules as OpenVersion.
func (m *Manager) StatVersion(ctx context.Context, v *store.ArtifactVersion) (Info, error) {
	if v == nil {
		return Info{}, errors.New("artifact: nil version")
	}
	ref, err := m.versionRef(ctx, v)
	if err != nil {
		return Info{}, fmt.Errorf("resolve version storage_ref: %w", err)
	}
	target := m.resolver.Store(ref.Backend)
	if target == nil {
		target = m.resolver.Primary()
	}
	if target == nil {
		return Info{}, errors.New("artifact: no store configured")
	}
	info, err := target.Stat(ctx, ref.Key)
	if err == nil {
		return info, nil
	}
	if !errors.Is(err, ErrNotFound) || m.resolver.Fallback() == nil || target == m.resolver.Fallback() {
		return Info{}, err
	}
	fallback := m.resolver.Fallback()
	info, fallbackErr := fallback.Stat(ctx, ref.Key)
	if fallbackErr != nil {
		if errors.Is(fallbackErr, ErrNotFound) {
			return Info{}, err
		}
		return Info{}, fallbackErr
	}
	m.recordFallback(v, ref, target, fallback)
	return info, nil
}

// Open returns a read-only handle to the local version file. It preserves the
// v0.5 *os.File semantics and rejects keys outside the local root. For S3
// deployments use OpenVersion instead.
func (m *Manager) Open(v *store.ArtifactVersion) (*os.File, error) {
	if v == nil {
		return nil, fmt.Errorf("nil version")
	}
	if m.root == "" {
		return nil, fmt.Errorf("local artifacts are not configured")
	}
	key := versionObjectKey(v)
	if key == "" {
		return nil, fmt.Errorf("invalid storage key")
	}
	var path string
	if m.local != nil {
		resolved, err := m.local.DiskPath(key)
		if err != nil {
			return nil, fmt.Errorf("invalid storage key")
		}
		path = resolved
	} else {
		if filepath.Base(key) != key || !filepath.IsLocal(key) {
			return nil, fmt.Errorf("invalid storage key")
		}
		path = filepath.Join(m.root, key)
	}
	return os.Open(path)
}

// Cleanup removes objects for old versions while preserving the current
// version and the most recent keep versions. Each version is deleted from the
// backend recorded on that version. It never deletes version metadata.
func (m *Manager) Cleanup(ctx context.Context, artifactID int64) error {
	versions, err := m.db.Artifacts().ListVersions(ctx, artifactID)
	if err != nil {
		return fmt.Errorf("list versions: %w", err)
	}

	current, err := m.db.Artifacts().CurrentVersion(ctx, artifactID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("get current version: %w", err)
	}

	keepSet := make(map[int64]struct{})
	keepKeys := make(map[string]struct{})
	markKept := func(v *store.ArtifactVersion) error {
		keepSet[v.ID] = struct{}{}
		ref, err := m.versionRef(ctx, v)
		if err != nil {
			return fmt.Errorf("resolve kept version storage_ref: %w", err)
		}
		keepKeys[ref.Backend+"|"+ref.Key] = struct{}{}
		return nil
	}
	if current != nil {
		if err := markKept(current); err != nil {
			return err
		}
	}
	for i := 0; i < len(versions) && i < m.keep; i++ {
		if err := markKept(&versions[i]); err != nil {
			return err
		}
	}

	for i := range versions {
		v := &versions[i]
		if _, ok := keepSet[v.ID]; ok {
			continue
		}
		ref, err := m.versionRef(ctx, v)
		if err != nil {
			return fmt.Errorf("resolve version storage_ref: %w", err)
		}
		// Content addressing can give two version rows the same object.
		// Never delete an object still referenced by a kept version.
		if _, ok := keepKeys[ref.Backend+"|"+ref.Key]; ok {
			continue
		}
		target := m.resolver.Store(ref.Backend)
		if target == nil {
			if m.logger != nil {
				m.logger.Warn("artifact cleanup skipped version with unconfigured backend",
					"version_id", v.ID, "key", ref.Key, "backend", ref.Backend)
			}
			continue
		}
		if err := target.Delete(ctx, ref.Key); err != nil {
			return fmt.Errorf("delete %s from %s: %w", ref.Key, ref.Backend, err)
		}
		if m.cache != nil {
			m.cache.Delete(ref.Key)
		}
	}
	return nil
}

// Health checks the primary backend for /healthz summaries.
func (m *Manager) Health(ctx context.Context) error {
	if m.resolver.Primary() == nil {
		return errors.New("artifact: no primary store configured")
	}
	return m.resolver.Primary().Health(ctx)
}

func sha256Of(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}
