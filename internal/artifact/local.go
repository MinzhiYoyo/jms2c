package artifact

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// LocalStore stores objects as regular files directly under root
// (<data.dir>/artifacts). It keeps the v0.5 on-disk layout unchanged.
type LocalStore struct {
	root string
}

// NewLocalStore returns a local backend rooted at root. The directory is
// created lazily by Put, Init or Health.
func NewLocalStore(root string) *LocalStore { return &LocalStore{root: root} }

// Root is the directory that holds local artifact files.
func (s *LocalStore) Root() string { return s.root }

// Name implements Store.
func (s *LocalStore) Name() string { return "local" }

// Init creates the root directory with 0700 permissions and removes stale
// temporary files left by interrupted writes.
func (s *LocalStore) Init() error {
	if err := os.MkdirAll(s.root, 0o700); err != nil {
		return fmt.Errorf("mkdir artifacts root: %w", err)
	}
	for _, dir := range []string{s.root, filepath.Join(s.root, "artifacts"), filepath.Join(s.root, "audit-details")} {
		matches, err := filepath.Glob(filepath.Join(dir, ".tmp-*"))
		if err != nil {
			return fmt.Errorf("glob artifacts tmp files: %w", err)
		}
		for _, f := range matches {
			_ = os.Remove(f)
		}
	}
	return nil
}

// RefKey returns the storage_ref key for one content hash. Local keys are
// relative to <data.dir>, not to this store root.
func (s *LocalStore) RefKey(sha string) string { return "artifacts/" + sha }

// DiskPath resolves a Store key to a filesystem path. Keys shaped as
// "artifacts/<name>" or "<prefix>/artifacts/<name>" map to <root>/<name> when
// the root already is the artifacts directory (the v0.5-v0.9 layout), and to
// <root>/artifacts/<name> otherwise. Legacy bare keys keep the old mapping.
func (s *LocalStore) DiskPath(key string) (string, error) {
	parsed, err := parseObjectKey(key)
	if err != nil {
		return "", err
	}
	if parsed.Legacy {
		return filepath.Join(s.root, parsed.Name), nil
	}
	if filepath.Base(s.root) == parsed.Class {
		return filepath.Join(s.root, parsed.Name), nil
	}
	return filepath.Join(s.root, parsed.Class, parsed.Name), nil
}

func (s *LocalStore) path(key string) (string, error) { return s.DiskPath(key) }

// Put writes r atomically to <root>/<key>. If a file with the same key and
// size already exists it returns success without rewriting it (idempotency).
// A file with the same key but a different size is treated as damaged and
// replaced atomically.
func (s *LocalStore) Put(ctx context.Context, key string, r io.Reader, size int64, contentType string) (Info, error) {
	if err := ctx.Err(); err != nil {
		return Info{}, err
	}
	path, err := s.path(key)
	if err != nil {
		return Info{}, err
	}
	if r == nil {
		return Info{}, errors.New("artifact store: nil reader")
	}
	if size < 0 {
		return Info{}, errors.New("artifact store: size is required for local Put")
	}
	if info, err := os.Stat(path); err == nil {
		if info.Size() == size {
			return Info{Key: key, Size: info.Size(), ContentType: contentType, ModTime: info.ModTime()}, nil
		}
	} else if !os.IsNotExist(err) {
		return Info{}, fmt.Errorf("stat %s: %w", key, err)
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return Info{}, fmt.Errorf("mkdir artifact directory: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-")
	if err != nil {
		return Info{}, fmt.Errorf("create temp: %w", err)
	}
	tmpPath := tmp.Name()
	keep := false
	defer func() {
		_ = tmp.Close()
		if !keep {
			_ = os.Remove(tmpPath)
		}
	}()

	written, err := io.Copy(tmp, r)
	if err != nil {
		return Info{}, fmt.Errorf("write %s: %w", key, err)
	}
	if written != size {
		return Info{}, fmt.Errorf("write %s: size mismatch: got %d, want %d", key, written, size)
	}
	if err := tmp.Chmod(0o600); err != nil {
		return Info{}, fmt.Errorf("chmod temp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return Info{}, fmt.Errorf("sync temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return Info{}, fmt.Errorf("close temp: %w", err)
	}
	// Prefer an atomic rename (it replaces on Unix). Windows refuses to rename
	// over an existing file, so remove the damaged target and retry there.
	if err := os.Rename(tmpPath, path); err != nil {
		if removeErr := os.Remove(path); removeErr != nil && !os.IsNotExist(removeErr) {
			return Info{}, fmt.Errorf("replace %s: %w", key, removeErr)
		}
		if err := os.Rename(tmpPath, path); err != nil {
			return Info{}, fmt.Errorf("rename %s: %w", key, err)
		}
	}
	keep = true
	info, err := os.Stat(path)
	if err != nil {
		return Info{}, fmt.Errorf("stat %s: %w", key, err)
	}
	return Info{Key: key, Size: info.Size(), ContentType: contentType, ModTime: info.ModTime()}, nil
}

// Stat implements Store.
func (s *LocalStore) Stat(ctx context.Context, key string) (Info, error) {
	if err := ctx.Err(); err != nil {
		return Info{}, err
	}
	path, err := s.path(key)
	if err != nil {
		return Info{}, err
	}
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return Info{}, fmt.Errorf("%w: %s", ErrNotFound, key)
		}
		return Info{}, fmt.Errorf("stat %s: %w", key, err)
	}
	if info.IsDir() {
		return Info{}, fmt.Errorf("%w: %s is a directory", ErrNotFound, key)
	}
	return Info{Key: key, Size: info.Size(), ModTime: info.ModTime()}, nil
}

// Open implements Store. It returns a reader limited to the requested range.
func (s *LocalStore) Open(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	path, err := s.path(key)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, key)
		}
		return nil, fmt.Errorf("open %s: %w", key, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat %s: %w", key, err)
	}
	size := info.Size()
	if offset < 0 {
		offset = 0
	}
	if offset > size {
		_ = f.Close()
		return nil, fmt.Errorf("open %s: offset %d beyond size %d", key, offset, size)
	}
	remaining := size - offset
	if length < 0 || length > remaining {
		length = remaining
	}
	return &sectionReadCloser{
		Reader: io.NewSectionReader(f, offset, length),
		closer: f,
	}, nil
}

// Delete implements Store. A missing object is not an error.
func (s *LocalStore) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	path, err := s.path(key)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove %s: %w", key, err)
	}
	return nil
}

// Health verifies that the root exists and is writable. It removes its probe
// file before returning.
func (s *LocalStore) Health(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.MkdirAll(s.root, 0o700); err != nil {
		return fmt.Errorf("local store unavailable: %w", err)
	}
	f, err := os.CreateTemp(s.root, ".health-*")
	if err != nil {
		return fmt.Errorf("local store unavailable: %w", err)
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	info, err := os.Stat(s.root)
	if err != nil {
		return fmt.Errorf("local store unavailable: %w", err)
	}
	if !info.IsDir() {
		return errors.New("local store unavailable: root is not a directory")
	}
	return nil
}

type sectionReadCloser struct {
	io.Reader
	closer io.Closer
}

func (r *sectionReadCloser) Close() error { return r.closer.Close() }
