package artifact

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// ErrNotFound reports that an object does not exist in a backend.
var ErrNotFound = errors.New("artifact store: not found")

// ErrUnavailable reports that a backend could not be reached or is unhealthy.
// Callers should map it to HTTP 503, not 404.
var ErrUnavailable = errors.New("artifact store: unavailable")

// Info describes one stored object.
type Info struct {
	Key         string
	Size        int64
	ContentType string
	ModTime     time.Time
}

// Store is the content-addressed artifact backend contract
//
// Key is always the database storage_key (a sha256 basename). Implementations
// must reject keys containing a path separator or "..".
//
// offset < 0 means "from the beginning"; length < 0 means "to the end".
// Put is idempotent: when an object with the same key and size already exists
// implementations may return success without writing again.
type Store interface {
	Name() string
	Put(ctx context.Context, key string, r io.Reader, size int64, contentType string) (Info, error)
	Stat(ctx context.Context, key string) (Info, error)
	Open(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error)
	Delete(ctx context.Context, key string) error
	Health(ctx context.Context) error
}

// validateStoreKey rejects anything that is not a plain basename. It remains
// the legacy v0.5 rule used by tests and old storage_key values.
func validateStoreKey(key string) error {
	switch {
	case key == "":
		return fmt.Errorf("%w: empty storage key", ErrNotFound)
	case key == "." || key == "..":
		return fmt.Errorf("invalid storage key %q", key)
	case strings.Contains(key, ".."):
		return fmt.Errorf("invalid storage key %q", key)
	case strings.ContainsAny(key, `/\`):
		return fmt.Errorf("invalid storage key %q", key)
	case path.Base(key) != key:
		return fmt.Errorf("invalid storage key %q", key)
	}
	return nil
}

// parsedObjectKey is one normalized object location. Class is "artifacts",
// "audit-details" or empty for a legacy basename. Prefix is any S3 prefix that
// preceded the class; local backends ignore it and apply the current data dir.
type parsedObjectKey struct {
	Class  string
	Name   string
	Prefix string
	Legacy bool
}

// parseObjectKey accepts the R3 key shapes used by storage_ref
// ("artifacts/<name>" or "<prefix>/artifacts/<name>", and the same for
// audit-details) plus the legacy bare basename. Traversal, backslashes and
// absolute paths are rejected.
func parseObjectKey(key string) (parsedObjectKey, error) {
	switch {
	case key == "":
		return parsedObjectKey{}, fmt.Errorf("%w: empty storage key", ErrNotFound)
	case strings.Contains(key, `\`):
		return parsedObjectKey{}, fmt.Errorf("invalid storage key %q", key)
	case strings.Contains(key, ".."):
		return parsedObjectKey{}, fmt.Errorf("invalid storage key %q", key)
	case path.IsAbs(key):
		return parsedObjectKey{}, fmt.Errorf("invalid storage key %q", key)
	case path.Clean(key) != key:
		return parsedObjectKey{}, fmt.Errorf("invalid storage key %q", key)
	}
	parts := strings.Split(key, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return parsedObjectKey{}, fmt.Errorf("invalid storage key %q", key)
		}
	}
	name := parts[len(parts)-1]
	if !filepath.IsLocal(name) {
		return parsedObjectKey{}, fmt.Errorf("invalid storage key %q", key)
	}
	if len(parts) == 1 {
		return parsedObjectKey{Name: name, Legacy: true}, nil
	}
	class := parts[len(parts)-2]
	switch class {
	case "artifacts", "audit-details":
	default:
		return parsedObjectKey{}, fmt.Errorf("invalid storage key %q: expected artifacts/ or audit-details/", key)
	}
	return parsedObjectKey{
		Class:  class,
		Name:   name,
		Prefix: strings.Join(parts[:len(parts)-2], "/"),
	}, nil
}

// §3.1. An empty prefix is allowed.
func validatePrefix(prefix string) error {
	switch {
	case strings.HasPrefix(prefix, "/"):
		return errors.New("storage.s3.prefix: must not start with /")
	case strings.Contains(prefix, ".."):
		return errors.New("storage.s3.prefix: must not contain ..")
	case strings.Contains(prefix, `\`):
		return errors.New("storage.s3.prefix: must not contain backslashes")
	}
	return nil
}
