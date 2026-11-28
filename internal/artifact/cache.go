package artifact

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Cache is the optional local read-through cache for the S3 backend
// failure degrades to a direct backend read.
type Cache struct {
	dir      string
	maxBytes int64
	ttl      time.Duration

	disabled atomic.Bool
	warnOnce atomic.Bool
	logger   *slog.Logger

	mu sync.Mutex
}

// NewCache returns a cache rooted at <dataDir>/cache/artifacts. maxBytes <= 0
// disables it. ttl <= 0 disables age-based cleanup but not eviction.
func NewCache(dataDir string, maxBytes int64, ttl time.Duration) *Cache {
	c := &Cache{
		dir:      filepath.Join(dataDir, "cache", "artifacts"),
		maxBytes: maxBytes,
		ttl:      ttl,
		logger:   slog.Default(),
	}
	if maxBytes <= 0 || dataDir == "" {
		c.disabled.Store(true)
	}
	return c
}

// Dir is the cache directory.
func (c *Cache) Dir() string { return c.dir }

// Enabled reports whether reads and writes may use the cache.
func (c *Cache) Enabled() bool { return c != nil && !c.disabled.Load() && c.maxBytes > 0 }

// SetLogger overrides the diagnostics logger.
func (c *Cache) SetLogger(l *slog.Logger) {
	if l != nil {
		c.logger = l
	}
}

func (c *Cache) warn(format string, args ...any) {
	if c.warnOnce.CompareAndSwap(false, true) && c.logger != nil {
		c.logger.Warn("artifact cache disabled", "reason", fmt.Sprintf(format, args...), "dir", c.dir)
	}
}

func (c *Cache) ensureDir() error {
	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		c.disabled.Store(true)
		c.warn("%v", err)
		return err
	}
	return nil
}

func (c *Cache) path(key string) (string, bool) {
	parsed, err := parseObjectKey(key)
	if err != nil {
		return "", false
	}
	if parsed.Class == "audit-details" {
		return "", false
	}
	return filepath.Join(c.dir, parsed.Name), true
}

// Get returns a cache hit for key when the cached size matches size. A size
// mismatch is treated as corruption: the file is removed and the lookup misses.
func (c *Cache) Get(key string, size int64) (*os.File, bool) {
	if !c.Enabled() {
		return nil, false
	}
	path, ok := c.path(key)
	if !ok {
		return nil, false
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, false
	}
	if size >= 0 && info.Size() != size {
		_ = f.Close()
		_ = os.Remove(path)
		if c.logger != nil {
			c.logger.Debug("artifact cache entry has wrong size; removed", "key", key, "got", info.Size(), "want", size)
		}
		return nil, false
	}
	// Touch on hit so eviction is LRU rather than insertion-order.
	now := time.Now()
	_ = os.Chtimes(path, now, now)
	return f, true
}

// Write copies one complete object into the cache atomically. It is used for
// publish write-through and is best-effort: callers may ignore the error.
func (c *Cache) Write(key string, r io.Reader, size int64) error {
	if !c.Enabled() || size < 0 || r == nil {
		return nil
	}
	path, ok := c.path(key)
	if !ok {
		return nil
	}
	if info, err := os.Stat(path); err == nil && info.Size() == size {
		return nil
	}
	if err := c.ensureDir(); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(c.dir, ".tmp-cache-")
	if err != nil {
		c.disabled.Store(true)
		c.warn("%v", err)
		return err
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
		return err
	}
	if written != size {
		return fmt.Errorf("cache write %s: size mismatch: got %d, want %d", key, written, size)
	}
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		if removeErr := os.Remove(path); removeErr != nil && !os.IsNotExist(removeErr) {
			return removeErr
		}
		if err := os.Rename(tmpPath, path); err != nil {
			return err
		}
	}
	keep = true
	return nil
}

// ReadThrough serves a complete object from the cache, or streams it from the
// backend while writing a temporary file. A successful read is finalized with
// fsync + atomic rename; failed or partial reads leave no cache entry.
func (c *Cache) ReadThrough(ctx context.Context, backend Store, key string, size int64) (io.ReadCloser, error) {
	if backend == nil {
		return nil, errors.New("artifact cache: nil backend")
	}
	if !c.Enabled() || size < 0 {
		return backend.Open(ctx, key, -1, -1)
	}
	if f, ok := c.Get(key, size); ok {
		return f, nil
	}
	src, err := backend.Open(ctx, key, -1, -1)
	if err != nil {
		return nil, err
	}
	if err := c.ensureDir(); err != nil {
		return src, nil
	}
	path, ok := c.path(key)
	if !ok {
		return src, nil
	}
	tmp, err := os.CreateTemp(c.dir, ".tmp-cache-")
	if err != nil {
		c.disabled.Store(true)
		c.warn("%v", err)
		return src, nil
	}
	_ = tmp.Chmod(0o600)
	return &cacheReader{
		src:      src,
		file:     tmp,
		tmpPath:  tmp.Name(),
		final:    path,
		expected: size,
		cache:    c,
	}, nil
}

// OpenRange serves a Range request. Full-object misses are read-through; a
// Range miss goes straight to the backend and is deliberately not cached.
func (c *Cache) OpenRange(ctx context.Context, backend Store, key string, size, offset, length int64) (io.ReadCloser, error) {
	if offset < 0 && length < 0 {
		return c.ReadThrough(ctx, backend, key, size)
	}
	if c.Enabled() && size >= 0 {
		if f, ok := c.Get(key, size); ok {
			if offset < 0 {
				offset = 0
			}
			if offset > size {
				_ = f.Close()
				return nil, fmt.Errorf("range offset %d beyond size %d", offset, size)
			}
			if length < 0 || offset+length > size {
				length = size - offset
			}
			return &sectionReadCloser{Reader: io.NewSectionReader(f, offset, length), closer: f}, nil
		}
	}
	return backend.Open(ctx, key, offset, length)
}

// Delete removes a cached object. Missing entries are ignored.
func (c *Cache) Delete(key string) {
	path, ok := c.path(key)
	if !ok {
		return
	}
	_ = os.Remove(path)
}

// Evict deletes least-recently-modified entries until the cache uses at most
// 90% of maxBytes. It is safe to call concurrently with reads and writes.
func (c *Cache) Evict() error {
	if !c.Enabled() {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entries, total, err := c.entries()
	if err != nil {
		return err
	}
	if c.maxBytes <= 0 || total <= c.maxBytes {
		return nil
	}
	target := c.maxBytes - c.maxBytes/10 // <= 90%
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].modTime.Before(entries[j].modTime)
	})
	for _, entry := range entries {
		if total <= target {
			break
		}
		if err := os.Remove(entry.path); err == nil {
			total -= entry.size
		}
	}
	return nil
}

// CleanupTTL deletes entries older than ttl. It returns how many were removed.
func (c *Cache) CleanupTTL(now time.Time) (int, error) {
	if !c.Enabled() || c.ttl <= 0 {
		return 0, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entries, _, err := c.entries()
	if err != nil {
		return 0, err
	}
	cutoff := now.Add(-c.ttl)
	removed := 0
	for _, entry := range entries {
		if entry.modTime.Before(cutoff) {
			if err := os.Remove(entry.path); err == nil {
				removed++
			}
		}
	}
	return removed, nil
}

// Maintain runs the periodic eviction and TTL cleanup used by the server's
// maintenance loop.
func (c *Cache) Maintain(now time.Time) error {
	_, err := c.CleanupTTL(now)
	if err != nil {
		return err
	}
	return c.Evict()
}

// SizeBytes returns the current cache usage.
func (c *Cache) SizeBytes() (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, total, err := c.entries()
	return total, err
}

type cacheEntry struct {
	path    string
	size    int64
	modTime time.Time
}

func (c *Cache) entries() ([]cacheEntry, int64, error) {
	list, err := os.ReadDir(c.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, nil
		}
		return nil, 0, err
	}
	var entries []cacheEntry
	var total int64
	for _, item := range list {
		if item.IsDir() || strings.HasPrefix(item.Name(), ".tmp-") {
			continue
		}
		info, err := item.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		entries = append(entries, cacheEntry{
			path:    filepath.Join(c.dir, item.Name()),
			size:    info.Size(),
			modTime: info.ModTime(),
		})
		total += info.Size()
	}
	return entries, total, nil
}

type cacheReader struct {
	src      io.ReadCloser
	file     *os.File
	tmpPath  string
	final    string
	expected int64
	total    int64
	cache    *Cache

	finalized bool
	aborted   bool
}

func (r *cacheReader) Read(p []byte) (int, error) {
	n, err := r.src.Read(p)
	if n > 0 && !r.aborted {
		if r.total+int64(n) > r.expected {
			r.abort()
		} else if _, writeErr := r.file.Write(p[:n]); writeErr != nil {
			r.cache.disabled.Store(true)
			r.cache.warn("%v", writeErr)
			r.abort()
		} else {
			r.total += int64(n)
		}
	}
	if errors.Is(err, io.EOF) && !r.aborted && !r.finalized {
		if r.total == r.expected {
			r.finalize()
		} else {
			r.abort()
		}
	}
	if err != nil && !errors.Is(err, io.EOF) {
		r.abort()
	}
	return n, err
}

func (r *cacheReader) Close() error {
	if !r.finalized && !r.aborted {
		r.abort()
	}
	return r.src.Close()
}

func (r *cacheReader) abort() {
	if r.aborted {
		return
	}
	r.aborted = true
	_ = r.file.Close()
	_ = os.Remove(r.tmpPath)
}

func (r *cacheReader) finalize() {
	if r.finalized || r.aborted {
		return
	}
	if err := r.file.Sync(); err != nil {
		r.abort()
		return
	}
	if err := r.file.Close(); err != nil {
		_ = os.Remove(r.tmpPath)
		r.aborted = true
		return
	}
	if err := os.Rename(r.tmpPath, r.final); err != nil {
		if removeErr := os.Remove(r.final); removeErr != nil && !os.IsNotExist(removeErr) {
			_ = os.Remove(r.tmpPath)
			r.aborted = true
			return
		}
		if err := os.Rename(r.tmpPath, r.final); err != nil {
			_ = os.Remove(r.tmpPath)
			r.aborted = true
			return
		}
	}
	r.finalized = true
}
