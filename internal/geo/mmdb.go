package geo

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"strings"
	"sync"

	"github.com/oschwald/maxminddb-golang/v2"

	"jms2c/internal/naming"
)

// MaxMMDBFileSize is the largest MMDB file accepted by OpenMMDB (200 MB).
const MaxMMDBFileSize int64 = 200 << 20

var (
	// ErrDatabaseTooLarge reports an MMDB file above MaxMMDBFileSize.
	ErrDatabaseTooLarge = errors.New("geo: MMDB file exceeds 200 MB")
	// ErrUnsupportedDatabase reports a database_type that is neither DB-IP nor GeoLite2.
	ErrUnsupportedDatabase = errors.New("geo: unsupported MMDB database type")
	// ErrInvalidMetadata reports unusable MMDB metadata.
	ErrInvalidMetadata = errors.New("geo: invalid MMDB metadata")
	// ErrClosed reports a lookup after Close.
	ErrClosed = errors.New("geo: MMDB reader is closed")
	// ErrNoReader reports a Service without an offline database.
	ErrNoReader = errors.New("geo: no MMDB reader")
)

// MMDB is a read-only DB-IP or GeoLite2 country database. It is safe for
// concurrent Lookup calls and Close.
type MMDB struct {
	mu     sync.RWMutex
	reader *maxminddb.Reader
	meta   Metadata
	closed bool
	err    error
}

var _ Reader = (*MMDB)(nil)

// OpenMMDB opens and verifies an MMDB file. The file must be a regular file of
// at most 200 MB, contain a DB-IP or GeoLite2 database and carry usable
// ip_version and build_epoch metadata.
func OpenMMDB(path string) (*MMDB, error) {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		return nil, fmt.Errorf("geo: MMDB path is empty")
	}

	info, err := os.Stat(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("geo: stat MMDB %q: %w", cleanPath, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("geo: MMDB %q is not a regular file", cleanPath)
	}
	if info.Size() == 0 {
		return nil, fmt.Errorf("geo: MMDB %q is empty", cleanPath)
	}
	if info.Size() > MaxMMDBFileSize {
		return nil, fmt.Errorf("%w: %q is %d bytes", ErrDatabaseTooLarge, cleanPath, info.Size())
	}

	db, err := maxminddb.Open(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("geo: open MMDB %q: %w", cleanPath, err)
	}
	return newMMDB(db, fmt.Sprintf("%q", cleanPath))
}

// newMMDB verifies reader and wraps it with validated metadata. name identifies
// the database in errors; callers pass a quoted path or "embedded". The reader
// is closed when verification or metadata validation fails.
func newMMDB(reader *maxminddb.Reader, name string) (*MMDB, error) {
	if err := reader.Verify(); err != nil {
		_ = reader.Close()
		return nil, fmt.Errorf("geo: verify MMDB %s: %w", name, err)
	}

	meta, err := metadataFromMaxMind(reader.Metadata)
	if err != nil {
		_ = reader.Close()
		return nil, fmt.Errorf("geo: validate MMDB %s: %w", name, err)
	}

	return &MMDB{reader: reader, meta: meta}, nil
}

// Metadata returns a copy of the database metadata.
func (m *MMDB) Metadata() Metadata {
	if m == nil {
		return Metadata{}
	}
	return cloneMetadata(m.meta)
}

// Lookup returns the country for addr. A missing record or a record without a
// usable country code returns found=false. Error values are reserved for
// invalid addresses, closed readers and database failures.
func (m *MMDB) Lookup(addr netip.Addr) (Location, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.closed || m.reader == nil {
		return Location{}, false, ErrClosed
	}
	if !addr.IsValid() {
		return Location{}, false, fmt.Errorf("geo: cannot look up an invalid address")
	}

	addr = addr.Unmap()
	result := m.reader.Lookup(addr)
	if err := result.Err(); err != nil {
		return Location{}, false, fmt.Errorf("geo: lookup %s: %w", addr, err)
	}
	if !result.Found() {
		return Location{}, false, nil
	}

	var record struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	if err := result.Decode(&record); err != nil {
		return Location{}, false, fmt.Errorf("geo: decode %s: %w", addr, err)
	}

	code := naming.NormalizeCountryCode(record.Country.ISOCode)
	if code == "" {
		return Location{}, false, nil
	}
	if _, ok := naming.CountryByAlpha2(code); !ok {
		return Location{}, false, nil
	}
	return Location{
		CountryCode: code,
		Source:      m.meta.Source,
		DBBuild:     m.meta.BuildEpoch,
	}, true, nil
}

// Close releases the database. It is idempotent and returns the first close
// error on every call.
func (m *MMDB) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return m.err
	}
	m.closed = true
	if m.reader != nil {
		m.err = m.reader.Close()
		m.reader = nil
	}
	return m.err
}

func metadataFromMaxMind(raw maxminddb.Metadata) (Metadata, error) {
	databaseType := strings.TrimSpace(raw.DatabaseType)
	source := sourceForDatabaseType(databaseType)
	if source == "" {
		return Metadata{}, fmt.Errorf("%w: %q", ErrUnsupportedDatabase, raw.DatabaseType)
	}
	if raw.IPVersion != 4 && raw.IPVersion != 6 {
		return Metadata{}, fmt.Errorf("%w: ip_version %d", ErrInvalidMetadata, raw.IPVersion)
	}
	if raw.BuildEpoch == 0 || uint64(raw.BuildEpoch) > math.MaxInt64 {
		return Metadata{}, fmt.Errorf("%w: build_epoch %d", ErrInvalidMetadata, raw.BuildEpoch)
	}

	return Metadata{
		DatabaseType: databaseType,
		BuildEpoch:   int64(raw.BuildEpoch),
		IPVersion:    int(raw.IPVersion),
		Source:       source,
		Description:  cloneStringMap(raw.Description),
		Languages:    append([]string(nil), raw.Languages...),
		NodeCount:    int(raw.NodeCount),
		RecordSize:   int(raw.RecordSize),
	}, nil
}

func sourceForDatabaseType(databaseType string) string {
	normalized := strings.ToLower(strings.TrimSpace(databaseType))
	switch {
	case strings.HasPrefix(normalized, "dbip"), strings.HasPrefix(normalized, "db-ip"):
		return SourceDBIP
	case strings.HasPrefix(normalized, "geolite2"):
		return SourceGeoLite2
	default:
		return ""
	}
}

func cloneMetadata(meta Metadata) Metadata {
	meta.Description = cloneStringMap(meta.Description)
	meta.Languages = append([]string(nil), meta.Languages...)
	return meta
}

func cloneStringMap(source map[string]string) map[string]string {
	if source == nil {
		return nil
	}
	clone := make(map[string]string, len(source))
	for key, value := range source {
		clone[key] = value
	}
	return clone
}
