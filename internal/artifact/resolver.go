package artifact

import (
	"context"
	"errors"
	"fmt"
	"io"
)

// Resolver maps a stored storage_backend name to a Store and implements the
type Resolver struct {
	primary  Store
	fallback Store
}

// NewResolver builds a resolver. Either store may be nil, but at least the
// primary should exist for writes.
func NewResolver(primary, fallback Store) *Resolver {
	return &Resolver{primary: primary, fallback: fallback}
}

// Primary returns the write backend.
func (r *Resolver) Primary() Store {
	if r == nil {
		return nil
	}
	return r.primary
}

// Fallback returns the configured read-only fallback, or nil.
func (r *Resolver) Fallback() Store {
	if r == nil {
		return nil
	}
	return r.fallback
}

// Store returns the backend recorded under name. Unknown names return nil.
func (r *Resolver) Store(name string) Store {
	if r == nil {
		return nil
	}
	if r.primary != nil && r.primary.Name() == name {
		return r.primary
	}
	if r.fallback != nil && r.fallback.Name() == name {
		return r.fallback
	}
	return nil
}

// Open reads from the backend named backend, falling back once on
// ErrNotFound. It returns the store that actually served the object so the
// caller can log a fallback warning and increment metrics.
func (r *Resolver) Open(ctx context.Context, backend, key string, offset, length int64) (io.ReadCloser, Store, error) {
	target := r.Store(backend)
	if target == nil {
		target = r.Primary()
	}
	if target == nil {
		return nil, nil, errors.New("artifact resolver: no backend configured")
	}
	reader, err := target.Open(ctx, key, offset, length)
	if err == nil {
		return reader, target, nil
	}
	if !errors.Is(err, ErrNotFound) || r.fallback == nil || target == r.fallback {
		return nil, target, err
	}
	reader, fallbackErr := r.fallback.Open(ctx, key, offset, length)
	if fallbackErr != nil {
		if errors.Is(fallbackErr, ErrNotFound) {
			return nil, target, err
		}
		return nil, r.fallback, fallbackErr
	}
	return reader, r.fallback, nil
}

// Stat mirrors Open for metadata.
func (r *Resolver) Stat(ctx context.Context, backend, key string) (Info, Store, error) {
	target := r.Store(backend)
	if target == nil {
		target = r.Primary()
	}
	if target == nil {
		return Info{}, nil, errors.New("artifact resolver: no backend configured")
	}
	info, err := target.Stat(ctx, key)
	if err == nil {
		return info, target, nil
	}
	if !errors.Is(err, ErrNotFound) || r.fallback == nil || target == r.fallback {
		return Info{}, target, err
	}
	info, fallbackErr := r.fallback.Stat(ctx, key)
	if fallbackErr != nil {
		if errors.Is(fallbackErr, ErrNotFound) {
			return Info{}, target, err
		}
		return Info{}, r.fallback, fallbackErr
	}
	return info, r.fallback, nil
}

// String is useful in diagnostics; it never contains credentials.
func (r *Resolver) String() string {
	if r == nil {
		return "artifact resolver: none"
	}
	primary := "none"
	if r.primary != nil {
		primary = r.primary.Name()
	}
	fallback := "none"
	if r.fallback != nil {
		fallback = r.fallback.Name()
	}
	return fmt.Sprintf("primary=%s fallback=%s", primary, fallback)
}
