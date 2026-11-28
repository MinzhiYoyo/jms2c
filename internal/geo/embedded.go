package geo

import (
	_ "embed"
	"errors"
	"fmt"
	"sync"

	"github.com/oschwald/maxminddb-golang/v2"
)

// embeddedDatabase is the DB-IP Lite Country MMDB compiled into the binary.
// The file is read-only, so every reader can share the same byte slice.
//
//go:embed assets/dbip-country-lite.mmdb
var embeddedDatabase []byte

var (
	embeddedMetadataOnce sync.Once
	embeddedMetadata     Metadata
	embeddedMetadataErr  error
)

// ErrNoEmbeddedDB reports a build without the built-in DB-IP Lite database.
var ErrNoEmbeddedDB = errors.New("geo: no embedded MMDB")

// HasEmbeddedDB reports whether this build includes the DB-IP Lite Country
// database. It is true for the default build.
func HasEmbeddedDB() bool {
	return len(embeddedDatabase) > 0
}

// OpenEmbedded opens an independent read-only reader over the built-in DB-IP
// Lite Country database. Every call returns a new reader; Close releases only
// that reader and never the shared embedded bytes.
func OpenEmbedded() (*MMDB, error) {
	if !HasEmbeddedDB() {
		return nil, ErrNoEmbeddedDB
	}

	reader, err := maxminddb.OpenBytes(embeddedDatabase)
	if err != nil {
		return nil, fmt.Errorf("geo: open embedded MMDB: %w", err)
	}
	return newMMDB(reader, "embedded")
}

// EmbeddedMetadata returns a copy of the built-in database metadata. The
// database is verified once; later calls reuse the result.
func EmbeddedMetadata() (Metadata, error) {
	if !HasEmbeddedDB() {
		return Metadata{}, ErrNoEmbeddedDB
	}
	embeddedMetadataOnce.Do(func() {
		reader, err := OpenEmbedded()
		if err != nil {
			embeddedMetadataErr = err
			return
		}
		embeddedMetadata = reader.Metadata()
		embeddedMetadataErr = reader.Close()
	})
	return cloneMetadata(embeddedMetadata), embeddedMetadataErr
}
