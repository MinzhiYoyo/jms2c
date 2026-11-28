package geo

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/oschwald/maxminddb-golang/v2"

	"jms2c/internal/store"
)

// MMDB administration defaults. The web/config layer may lower the limits but
// never raise them above the spec maximums.
const (
	DefaultMMDBIncomingDir           = "incoming"
	DefaultMMDBMaxFileBytes    int64 = 200 << 20
	DefaultMMDBMaxDecompressed int64 = 100 << 20
	DefaultMMDBKeepRetired           = 2
	DefaultMMDBMaxStaleness          = 1080 * time.Hour
)

var (
	// ErrInvalidMMDBFilename reports a path traversal, separator or extension
	// that is not allowed for an incoming candidate.
	ErrInvalidMMDBFilename = errors.New("geo: invalid MMDB filename")
	// ErrMMDBDecompressLimit reports a gzip payload above the configured limit.
	ErrMMDBDecompressLimit = errors.New("geo: MMDB decompressed size exceeds the limit")
	// ErrEmptyMMDB reports a database whose sample IPv4 lookups all miss.
	ErrEmptyMMDB = errors.New("geo: MMDB has no country data for sample addresses")
)

// MMDBAdminOptions configures the manager. GeoDir is the data/geo directory.
type MMDBAdminOptions struct {
	GeoDir              string
	IncomingDir         string
	Service             *Service
	MaxFileBytes        int64
	MaxDecompressedSize int64
	KeepRetired         int
	KeepRetiredSet      bool
	MaxStaleness        time.Duration
	Now                 func() time.Time
}

// MMDBCandidate is one file found in data/geo/incoming.
type MMDBCandidate struct {
	Filename   string
	SizeBytes  int64
	ModifiedAt time.Time
	Compressed bool
}

// MMDBValidation is the result of checking one candidate. Version is the row
// written to geo_mmdb_versions, including rejected rows.
type MMDBValidation struct {
	Version  store.MMDBVersion
	Sample   map[string]string
	Warnings []string
	Expired  bool
}

// MMDBActivation reports an activation or rollback.
type MMDBActivation struct {
	Filename         string
	PreviousFilename string
	Version          store.MMDBVersion
	Warnings         []string
}

// MMDBStatus is the read model used by the settings page.
type MMDBStatus struct {
	CurrentFile string
	Available   bool
	Active      *store.MMDBVersion
	Versions    []store.MMDBVersion
	Warnings    []string
}

// MMDBManager scans, validates, activates and rolls back external MMDB files.
// It serializes file/pointer changes with one mutex; activations are never
// performed in place because Windows cannot replace a memory-mapped file.
type MMDBManager struct {
	st   *store.Store
	opts MMDBAdminOptions
	now  func() time.Time
	mu   sync.Mutex
}

// NewMMDBManager builds a manager. GeoDir is required; IncomingDir defaults to
// "incoming" relative to GeoDir.
func NewMMDBManager(st *store.Store, opts MMDBAdminOptions) (*MMDBManager, error) {
	if st == nil {
		return nil, errors.New("geo: MMDB manager needs a store")
	}
	if strings.TrimSpace(opts.GeoDir) == "" {
		return nil, errors.New("geo: MMDB manager needs data/geo directory")
	}
	opts.GeoDir = filepath.Clean(opts.GeoDir)
	if strings.TrimSpace(opts.IncomingDir) == "" {
		opts.IncomingDir = DefaultMMDBIncomingDir
	}
	opts.IncomingDir = filepath.Clean(opts.IncomingDir)
	if filepath.IsAbs(opts.IncomingDir) || opts.IncomingDir == ".." ||
		strings.HasPrefix(opts.IncomingDir, ".."+string(os.PathSeparator)) {
		return nil, errors.New("geo: MMDB incoming directory must stay under data/geo")
	}
	if opts.MaxFileBytes <= 0 || opts.MaxFileBytes > DefaultMMDBMaxFileBytes {
		opts.MaxFileBytes = DefaultMMDBMaxFileBytes
	}
	if opts.MaxDecompressedSize <= 0 || opts.MaxDecompressedSize > DefaultMMDBMaxDecompressed {
		opts.MaxDecompressedSize = DefaultMMDBMaxDecompressed
	}
	if !opts.KeepRetiredSet && opts.KeepRetired == 0 {
		opts.KeepRetired = DefaultMMDBKeepRetired
	}
	if opts.KeepRetired < 0 {
		opts.KeepRetired = 0
	}
	if opts.KeepRetired > 5 {
		opts.KeepRetired = 5
	}
	if opts.MaxStaleness == 0 {
		opts.MaxStaleness = DefaultMMDBMaxStaleness
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &MMDBManager{st: st, opts: opts, now: opts.Now}, nil
}

func (m *MMDBManager) incomingPath() string {
	return filepath.Join(m.opts.GeoDir, m.opts.IncomingDir)
}

// ScanCandidates lists safe incoming files. Missing directories are treated as
// empty so a first deployment does not fail the settings page.
func (m *MMDBManager) ScanCandidates(ctx context.Context) ([]MMDBCandidate, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(m.incomingPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]MMDBCandidate, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !validMMDBFilename(name) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		out = append(out, MMDBCandidate{
			Filename:   name,
			SizeBytes:  info.Size(),
			ModifiedAt: info.ModTime(),
			Compressed: strings.HasSuffix(strings.ToLower(name), ".gz"),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Filename < out[j].Filename })
	return out, nil
}

// Validate checks one incoming candidate, writes candidate/rejected metadata
// and returns enough detail for admin.geo.mmdb_validate. A validation failure
// returns both the persisted rejected row and a non-nil error.
func (m *MMDBManager) Validate(ctx context.Context, filename string) (MMDBValidation, error) {
	if err := ctx.Err(); err != nil {
		return MMDBValidation{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	source, info, err := m.candidateFile(filename)
	if err != nil {
		return MMDBValidation{}, err
	}
	result := MMDBValidation{Sample: make(map[string]string)}
	result.Version = store.MMDBVersion{
		Filename:  filepath.Base(source),
		Status:    store.MMDBStatusCandidate,
		SizeBytes: info.Size(),
		CreatedAt: m.now().Unix(),
	}
	if existing, err := m.st.MMDB().GetMMDBVersion(ctx, result.Version.Filename); err == nil {
		if existing.Status == store.MMDBStatusActive {
			return MMDBValidation{}, fmt.Errorf("%w: %s is already the active version",
				store.ErrMMDBStatus, existing.Filename)
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return MMDBValidation{}, err
	}

	prepared, err := m.prepareSource(source, info)
	if err != nil {
		return m.reject(ctx, result, err)
	}
	defer prepared.cleanup()
	result.Version.SizeBytes = prepared.size
	result.Version.SHA256 = prepared.sha256
	// Record metadata even when the type is unsupported or the file fails
	// Verify, so the audit trail can show what was actually supplied.
	if databaseType, buildEpoch, ipVersion, metaErr := peekMMDBMetadata(prepared.path); metaErr == nil {
		result.Version.DatabaseType = databaseType
		result.Version.BuildEpoch = buildEpoch
		result.Version.IPVersion = ipVersion
	}

	reader, err := OpenMMDB(prepared.path)
	if err != nil {
		return m.reject(ctx, result, err)
	}
	defer reader.Close()

	meta := reader.Metadata()
	result.Version.DatabaseType = meta.DatabaseType
	result.Version.BuildEpoch = meta.BuildEpoch
	result.Version.IPVersion = meta.IPVersion
	if err := validateAdminMetadata(meta); err != nil {
		return m.reject(ctx, result, err)
	}
	sample, err := sampleMMDB(reader)
	if err != nil {
		return m.reject(ctx, result, err)
	}
	result.Sample = sample

	if m.stale(meta) {
		result.Expired = true
		result.Warnings = append(result.Warnings, fmt.Sprintf(
			"MMDB build %s is older than %s; activation is allowed with a warning",
			meta.BuildTime().UTC().Format("2006-01-02"), m.opts.MaxStaleness))
	}
	result.Version.Status = store.MMDBStatusCandidate
	result.Version.ValidationError = ""
	if err := m.st.MMDB().UpsertMMDBVersion(ctx, &result.Version); err != nil {
		return result, err
	}
	return result, nil
}

func (m *MMDBManager) reject(ctx context.Context, result MMDBValidation, cause error) (MMDBValidation, error) {
	result.Version.Status = store.MMDBStatusRejected
	result.Version.ValidationError = cause.Error()
	if err := m.st.MMDB().UpsertMMDBVersion(ctx, &result.Version); err != nil {
		return result, errors.Join(cause, err)
	}
	return result, cause
}

func (m *MMDBManager) stale(meta Metadata) bool {
	if m.opts.MaxStaleness <= 0 || meta.BuildEpoch <= 0 {
		return false
	}
	return m.now().Sub(meta.BuildTime()) > m.opts.MaxStaleness
}

// Activate copies the candidate to a versioned file, switches data/geo/current
// and swaps the in-process reader. Any failure after the pointer swap restores
// the previous reader and pointer.
func (m *MMDBManager) Activate(ctx context.Context, filename string, activatedBy *int64) (MMDBActivation, error) {
	if err := ctx.Err(); err != nil {
		return MMDBActivation{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	source, info, err := m.candidateFile(filename)
	if err != nil {
		return MMDBActivation{}, err
	}
	candidate, err := m.st.MMDB().GetMMDBVersion(ctx, filepath.Base(source))
	if err != nil {
		return MMDBActivation{}, err
	}
	if candidate.Status != store.MMDBStatusCandidate {
		return MMDBActivation{}, fmt.Errorf("%w: %s is %s, want candidate",
			store.ErrMMDBStatus, candidate.Filename, candidate.Status)
	}
	if candidate.ValidationError != "" {
		return MMDBActivation{}, fmt.Errorf("geo: candidate %q has validation errors", candidate.Filename)
	}

	prepared, err := m.prepareSource(source, info)
	if err != nil {
		return MMDBActivation{}, err
	}
	defer prepared.cleanup()
	if prepared.sha256 != candidate.SHA256 {
		err = fmt.Errorf("geo: candidate %q changed after validation", candidate.Filename)
		_, _ = m.reject(ctx, MMDBValidation{Version: *candidate}, err)
		return MMDBActivation{}, err
	}

	targetName, targetPath, err := m.uniqueVersionedPath(candidate.DatabaseType, candidate.BuildEpoch)
	if err != nil {
		return MMDBActivation{}, err
	}
	if err := copyFileAtomic(prepared.path, targetPath); err != nil {
		return MMDBActivation{}, err
	}
	removeTarget := true
	defer func() {
		if removeTarget {
			_ = os.Remove(targetPath)
		}
	}()

	finalSHA, finalSize, err := hashFile(targetPath)
	if err != nil {
		return MMDBActivation{}, err
	}
	if finalSHA != candidate.SHA256 || (candidate.SizeBytes > 0 && finalSize != candidate.SizeBytes) {
		return MMDBActivation{}, fmt.Errorf("geo: copied MMDB %q does not match the validated checksum", targetName)
	}

	newReader, err := OpenMMDB(targetPath)
	if err != nil {
		return MMDBActivation{}, err
	}
	closeNew := true
	defer func() {
		if closeNew {
			_ = newReader.Close()
		}
	}()
	if _, err := sampleMMDB(newReader); err != nil {
		return MMDBActivation{}, err
	}
	if err := validateAdminMetadata(newReader.Metadata()); err != nil {
		return MMDBActivation{}, err
	}

	previousCurrent, previousBytes, err := m.readCurrent()
	if err != nil {
		return MMDBActivation{}, err
	}
	warnings := make([]string, 0, 2)
	if previousCurrent != "" {
		if info, statErr := os.Lstat(filepath.Join(m.opts.GeoDir, previousCurrent)); statErr != nil || !info.Mode().IsRegular() {
			warnings = append(warnings, fmt.Sprintf("previous current MMDB %q is missing", previousCurrent))
		}
	}
	if err := m.writeCurrent(targetName); err != nil {
		return MMDBActivation{}, err
	}
	restoreCurrent := true
	defer func() {
		if restoreCurrent {
			_ = m.restoreCurrent(previousBytes)
		}
	}()

	var oldReader Reader
	if m.opts.Service != nil {
		oldReader = m.opts.Service.ReplaceReader(newReader)
		closeNew = false
	}

	version := store.MMDBVersion{
		Filename:     targetName,
		DatabaseType: candidate.DatabaseType,
		BuildEpoch:   candidate.BuildEpoch,
		IPVersion:    candidate.IPVersion,
		SizeBytes:    candidate.SizeBytes,
		SHA256:       candidate.SHA256,
		Status:       store.MMDBStatusCandidate,
		CreatedAt:    m.now().Unix(),
	}
	if err := m.st.MMDB().UpsertMMDBVersion(ctx, &version); err != nil {
		if m.opts.Service != nil {
			m.opts.Service.ReplaceReader(oldReader)
			_ = newReader.Close()
		}
		return MMDBActivation{}, err
	}
	defer func() {
		if removeTarget {
			_ = m.st.MMDB().SetMMDBStatus(context.Background(), targetName,
				store.MMDBStatusRejected, "activation failed", nil, nil)
		}
	}()
	if err := m.st.MMDB().ActivateMMDBVersion(ctx, targetName, m.now().Unix(), activatedBy, m.opts.KeepRetired); err != nil {
		if m.opts.Service != nil {
			m.opts.Service.ReplaceReader(oldReader)
			_ = newReader.Close()
		}
		return MMDBActivation{}, err
	}

	restoreCurrent = false
	removeTarget = false
	if m.opts.Service == nil {
		_ = newReader.Close()
	} else if oldReader != nil {
		_ = oldReader.Close()
	}
	closeNew = false
	active, err := m.st.MMDB().GetMMDBVersion(ctx, targetName)
	if err != nil {
		return MMDBActivation{}, err
	}
	return MMDBActivation{
		Filename:         targetName,
		PreviousFilename: previousCurrent,
		Version:          *active,
		Warnings:         warnings,
	}, nil
}

// Rollback restores a retired version. The active row and current pointer only
// change after the file is verified and a new reader is open.
func (m *MMDBManager) Rollback(ctx context.Context, filename string, activatedBy *int64) (MMDBActivation, error) {
	if err := ctx.Err(); err != nil {
		return MMDBActivation{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	filename = strings.TrimSpace(filename)
	if !validMMDBFilename(filename) {
		return MMDBActivation{}, fmt.Errorf("%w: %q", ErrInvalidMMDBFilename, filename)
	}
	version, err := m.st.MMDB().GetMMDBVersion(ctx, filename)
	if err != nil {
		return MMDBActivation{}, err
	}
	if version.Status != store.MMDBStatusRetired {
		return MMDBActivation{}, fmt.Errorf("%w: %s is %s, want retired",
			store.ErrMMDBStatus, filename, version.Status)
	}
	path := filepath.Join(m.opts.GeoDir, filename)
	info, err := os.Lstat(path)
	if err != nil {
		return MMDBActivation{}, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return MMDBActivation{}, fmt.Errorf("%w: %q is not a regular file", ErrInvalidMMDBFilename, filename)
	}
	sha, size, err := hashFile(path)
	if err != nil {
		return MMDBActivation{}, err
	}
	if version.SHA256 != "" && sha != version.SHA256 {
		return MMDBActivation{}, fmt.Errorf("geo: MMDB %q no longer matches its checksum", filename)
	}
	if version.SizeBytes > 0 && size != version.SizeBytes {
		return MMDBActivation{}, fmt.Errorf("geo: MMDB %q no longer matches its size", filename)
	}
	newReader, err := OpenMMDB(path)
	if err != nil {
		return MMDBActivation{}, err
	}
	closeNew := true
	defer func() {
		if closeNew {
			_ = newReader.Close()
		}
	}()
	if _, err := sampleMMDB(newReader); err != nil {
		return MMDBActivation{}, err
	}
	if err := validateAdminMetadata(newReader.Metadata()); err != nil {
		return MMDBActivation{}, err
	}

	previousCurrent, previousBytes, err := m.readCurrent()
	if err != nil {
		return MMDBActivation{}, err
	}
	if err := m.writeCurrent(filename); err != nil {
		return MMDBActivation{}, err
	}
	restoreCurrent := true
	defer func() {
		if restoreCurrent {
			_ = m.restoreCurrent(previousBytes)
		}
	}()

	var oldReader Reader
	if m.opts.Service != nil {
		oldReader = m.opts.Service.ReplaceReader(newReader)
		closeNew = false
	}
	if err := m.st.MMDB().RollbackMMDBVersion(ctx, filename, m.now().Unix(), activatedBy); err != nil {
		if m.opts.Service != nil {
			m.opts.Service.ReplaceReader(oldReader)
			_ = newReader.Close()
		}
		return MMDBActivation{}, err
	}

	restoreCurrent = false
	if m.opts.Service == nil {
		_ = newReader.Close()
	} else if oldReader != nil {
		_ = oldReader.Close()
	}
	closeNew = false
	active, err := m.st.MMDB().GetMMDBVersion(ctx, filename)
	if err != nil {
		return MMDBActivation{}, err
	}
	return MMDBActivation{
		Filename:         filename,
		PreviousFilename: previousCurrent,
		Version:          *active,
	}, nil
}

// Status returns the current pointer, active row and all versions.
func (m *MMDBManager) Status(ctx context.Context) (MMDBStatus, error) {
	current, _, err := m.readCurrent()
	if err != nil {
		return MMDBStatus{}, err
	}
	versions, err := m.st.MMDB().ListMMDBVersions(ctx, "")
	if err != nil {
		return MMDBStatus{}, err
	}
	status := MMDBStatus{CurrentFile: current, Versions: versions}
	if current != "" {
		status.Available = true
	}
	active, err := m.st.MMDB().ActiveMMDBVersion(ctx)
	if err == nil {
		status.Active = active
	} else if !errors.Is(err, store.ErrNotFound) {
		return MMDBStatus{}, err
	}
	return status, nil
}

// OpenCurrent opens the file named by data/geo/current.
func (m *MMDBManager) OpenCurrent() (*MMDB, string, error) {
	return OpenCurrentMMDB(m.opts.GeoDir)
}

// CurrentMMDBFile returns the basename stored in data/geo/current. It returns
// ErrNoReader when the pointer file does not exist or is empty.
func CurrentMMDBFile(geoDir string) (string, error) {
	geoDir = filepath.Clean(geoDir)
	data, err := os.ReadFile(filepath.Join(geoDir, "current"))
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrNoReader
	}
	if err != nil {
		return "", err
	}
	name := strings.TrimSpace(string(data))
	if name == "" {
		return "", ErrNoReader
	}
	if !validMMDBFilename(name) {
		return "", fmt.Errorf("%w: current points at %q", ErrInvalidMMDBFilename, name)
	}
	return name, nil
}

// OpenCurrentMMDB opens the database named by data/geo/current. It is the
// startup helper for callers that resolve geo.database === "" to the managed
// pointer file before falling back to the embedded database.
func OpenCurrentMMDB(geoDir string) (*MMDB, string, error) {
	name, err := CurrentMMDBFile(geoDir)
	if err != nil {
		return nil, "", err
	}
	reader, err := OpenMMDB(filepath.Join(filepath.Clean(geoDir), name))
	if err != nil {
		return nil, name, err
	}
	return reader, name, nil
}

type preparedMMDB struct {
	path    string
	size    int64
	sha256  string
	cleanup func()
}

func (m *MMDBManager) candidateFile(filename string) (string, os.FileInfo, error) {
	filename = strings.TrimSpace(filename)
	if !validMMDBFilename(filename) {
		return "", nil, fmt.Errorf("%w: %q", ErrInvalidMMDBFilename, filename)
	}
	path := filepath.Join(m.incomingPath(), filename)
	info, err := os.Lstat(path)
	if err != nil {
		return "", nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return "", nil, fmt.Errorf("%w: %q is not a regular file", ErrInvalidMMDBFilename, filename)
	}
	if info.Size() <= 0 {
		return "", nil, fmt.Errorf("geo: MMDB %q is empty", filename)
	}
	if info.Size() > m.opts.MaxFileBytes {
		return "", nil, fmt.Errorf("%w: %q is %d bytes", ErrDatabaseTooLarge, filename, info.Size())
	}
	return path, info, nil
}

func (m *MMDBManager) prepareSource(source string, info os.FileInfo) (preparedMMDB, error) {
	if !strings.HasSuffix(strings.ToLower(source), ".gz") {
		sha, size, err := hashFile(source)
		if err != nil {
			return preparedMMDB{}, err
		}
		return preparedMMDB{path: source, size: size, sha256: sha, cleanup: func() {}}, nil
	}

	if err := os.MkdirAll(m.opts.GeoDir, 0o750); err != nil {
		return preparedMMDB{}, err
	}
	tmp, err := os.CreateTemp(m.opts.GeoDir, ".mmdb-gz-*")
	if err != nil {
		return preparedMMDB{}, err
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }
	fail := func(err error) (preparedMMDB, error) {
		_ = tmp.Close()
		cleanup()
		return preparedMMDB{}, err
	}

	file, err := os.Open(source)
	if err != nil {
		return fail(err)
	}
	defer file.Close()
	gz, err := gzip.NewReader(file)
	if err != nil {
		return fail(fmt.Errorf("geo: open gzip MMDB %q: %w", filepath.Base(source), err))
	}
	defer gz.Close()

	hash := sha256.New()
	written, err := io.Copy(io.MultiWriter(tmp, hash), io.LimitReader(gz, m.opts.MaxDecompressedSize+1))
	if err != nil {
		return fail(fmt.Errorf("geo: decompress MMDB %q: %w", filepath.Base(source), err))
	}
	if written > m.opts.MaxDecompressedSize {
		return fail(fmt.Errorf("%w: %q exceeds %d bytes",
			ErrMMDBDecompressLimit, filepath.Base(source), m.opts.MaxDecompressedSize))
	}
	if written == 0 {
		return fail(fmt.Errorf("geo: decompressed MMDB %q is empty", filepath.Base(source)))
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		return fail(err)
	}
	return preparedMMDB{
		path:    tmpPath,
		size:    written,
		sha256:  hex.EncodeToString(hash.Sum(nil)),
		cleanup: cleanup,
	}, nil
}

func validMMDBFilename(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." {
		return false
	}
	if name != filepath.Base(name) || strings.ContainsAny(name, `/\:`) {
		return false
	}
	if strings.Contains(name, "..") || !utf8Safe(name) {
		return false
	}
	for _, r := range name {
		if r > unicode.MaxASCII {
			return false
		}
		switch {
		case r >= 'A' && r <= 'Z':
		case r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9':
		case r == '.', r == '_', r == '-':
		default:
			return false
		}
	}
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".mmdb") || strings.HasSuffix(lower, ".mmdb.gz")
}

func utf8Safe(value string) bool {
	for _, r := range value {
		if r == unicode.ReplacementChar {
			return false
		}
	}
	return true
}

func peekMMDBMetadata(path string) (string, int64, int, error) {
	db, err := maxminddb.Open(path)
	if err != nil {
		return "", 0, 0, err
	}
	defer db.Close()
	raw := db.Metadata
	buildEpoch := int64(0)
	if epoch := uint64(raw.BuildEpoch); epoch > 0 && epoch < 1<<63 {
		buildEpoch = int64(epoch)
	}
	return raw.DatabaseType, buildEpoch, int(raw.IPVersion), nil
}

func validateAdminMetadata(meta Metadata) error {
	if meta.BuildEpoch <= 0 {
		return fmt.Errorf("%w: build_epoch %d", ErrInvalidMetadata, meta.BuildEpoch)
	}
	if meta.IPVersion != 4 && meta.IPVersion != 6 {
		return fmt.Errorf("%w: ip_version %d", ErrInvalidMetadata, meta.IPVersion)
	}
	databaseType := strings.ToLower(strings.TrimSpace(meta.DatabaseType))
	switch {
	case strings.HasPrefix(databaseType, "dbip"), strings.HasPrefix(databaseType, "db-ip"):
	case strings.HasPrefix(databaseType, "geolite2-country"):
	default:
		return fmt.Errorf("%w: %q", ErrUnsupportedDatabase, meta.DatabaseType)
	}
	return nil
}

func sampleMMDB(reader *MMDB) (map[string]string, error) {
	samples := map[string]string{}
	foundIPv4 := false
	for _, raw := range []string{"1.1.1.1", "8.8.8.8", "2001:4860:4860::8888"} {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return nil, err
		}
		location, found, err := reader.Lookup(addr)
		if err != nil {
			return nil, fmt.Errorf("geo: MMDB sample lookup %s: %w", raw, err)
		}
		if !found {
			continue
		}
		samples[raw] = location.CountryCode
		if addr.Is4() {
			foundIPv4 = true
		}
	}
	if !foundIPv4 {
		return nil, ErrEmptyMMDB
	}
	return samples, nil
}

func (m *MMDBManager) uniqueVersionedPath(databaseType string, buildEpoch int64) (string, string, error) {
	slug := versionSlug(databaseType)
	if slug == "" {
		slug = "mmdb-country"
	}
	date := time.Unix(buildEpoch, 0).UTC().Format("2006-01")
	base := slug + "-" + date
	for suffix := 0; suffix < 1000; suffix++ {
		name := base + ".mmdb"
		if suffix > 0 {
			name = fmt.Sprintf("%s-%d.mmdb", base, suffix+1)
		}
		path := filepath.Join(m.opts.GeoDir, name)
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			return name, path, nil
		} else if err != nil {
			return "", "", err
		}
	}
	return "", "", fmt.Errorf("geo: cannot allocate a versioned MMDB filename for %q", base)
}

func versionSlug(databaseType string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(databaseType)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
			continue
		}
		if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func hashFile(path string) (string, int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer file.Close()
	hash := sha256.New()
	size, err := io.Copy(hash, file)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(hash.Sum(nil)), size, nil
}

func copyFileAtomic(source, target string) error {
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".mmdb-copy-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	file, err := os.Open(source)
	if err != nil {
		cleanup()
		return err
	}
	defer file.Close()
	if _, err := io.Copy(tmp, file); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func (m *MMDBManager) readCurrent() (string, []byte, error) {
	path := filepath.Join(m.opts.GeoDir, "current")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	name := strings.TrimSpace(string(data))
	if name == "" {
		return "", data, nil
	}
	if !validMMDBFilename(name) {
		return "", data, fmt.Errorf("%w: current points at %q", ErrInvalidMMDBFilename, name)
	}
	return name, data, nil
}

func (m *MMDBManager) writeCurrent(name string) error {
	path := filepath.Join(m.opts.GeoDir, "current")
	if err := os.MkdirAll(m.opts.GeoDir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(m.opts.GeoDir, ".current-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := io.WriteString(tmp, name+"\n"); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func (m *MMDBManager) restoreCurrent(previous []byte) error {
	path := filepath.Join(m.opts.GeoDir, "current")
	if len(previous) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	tmp, err := os.CreateTemp(m.opts.GeoDir, ".current-restore-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(previous); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}
