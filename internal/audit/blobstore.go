package audit

import (
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"jms2c/internal/config"
)

// Blob categories accepted by BlobStore.Store. The category only decides which
// audit.blob_store.store_* switch applies; it is stored in the sidecar for
// operators and never contains the body itself.
const (
	CategoryUpstreamRaw       = "upstream_raw"
	CategoryUpstreamConverted = "upstream_converted"
	CategoryDownload          = "download"
	CategoryHTTP              = "http"
	CategoryHTTPRequest       = "http_request"
	CategoryHTTPResponse      = "http_response"
)

const (
	blobRootName   = "audit-blobs"
	blobDirPerm    = 0o700
	blobFilePerm   = 0o600
	blobSidecarVer = 1
)

// blobPathPattern is the strict reference format from
var blobPathPattern = regexp.MustCompile(`^[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{32}_[0-9a-f]{40}_[0-9a-f]{64}_[0-9]+\.bin$`)

var (
	// ErrBlobNotStored means the audit row only kept metadata and no body file
	// exists. It is intentionally distinct from ErrBlobNotFound so callers can
	// show "正文未保存" instead of "内容已清理".
	ErrBlobNotStored = errors.New("audit: blob body not stored")
	// ErrBlobNotFound means the reference points at a body file that no longer
	// exists.
	ErrBlobNotFound = errors.New("audit: blob not found")
	// ErrBlobInvalidPath means the reference is not one of the strict relative
	// blob paths produced by this package.
	ErrBlobInvalidPath = errors.New("audit: invalid blob path")
	// ErrBlobUnsafePath means the path exists but is a symlink or a non-regular
	// file, or it escapes the blob root.
	ErrBlobUnsafePath = errors.New("audit: unsafe blob path")
	// ErrUnknownBlobCategory means the caller passed a category this version
	// does not know, so no storage switch can be applied.
	ErrUnknownBlobCategory = errors.New("audit: unknown blob category")
)

// BlobRef is the JSON-serializable reference stored in audit_logs.detail_json.
// Metadata mode only fills stored, sha256, size and content_type; body mode also
type BlobRef struct {
	Stored      bool   `json:"stored"`
	Path        string `json:"path,omitempty"`
	MD5         string `json:"md5,omitempty"`
	SHA1        string `json:"sha1,omitempty"`
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size"`
	ContentType string `json:"content_type,omitempty"`
	// ArtifactVersionID is set for converted_blob references that also point at
	ArtifactVersionID int64 `json:"artifact_version_id,omitempty"`
}

// BlobSidecar is the .json file written next to every stored .bin. It carries
// metadata only and never a copy of the body.
type BlobSidecar struct {
	Version          int    `json:"version"`
	Path             string `json:"path"`
	MD5              string `json:"md5"`
	SHA1             string `json:"sha1"`
	SHA256           string `json:"sha256"`
	Size             int64  `json:"size"`
	ContentType      string `json:"content_type,omitempty"`
	Category         string `json:"category,omitempty"`
	OriginalFilename string `json:"original_filename,omitempty"`
	Encoding         string `json:"encoding,omitempty"`
	Truncated        bool   `json:"truncated,omitempty"`
	CreatedAt        int64  `json:"created_at"`
	LastReferencedAt int64  `json:"last_referenced_at"`
}

// BlobReader is a safely opened body file. The caller owns File and must call
// Close. Size, SHA256, ContentType and ModTime provide the values a web handler
// needs for attachment/nosniff/Range/ETag responses.
type BlobReader struct {
	File        *os.File
	Path        string
	Size        int64
	SHA256      string
	ContentType string
	ModTime     time.Time
}

func (r *BlobReader) Close() error {
	if r == nil || r.File == nil {
		return nil
	}
	return r.File.Close()
}

// BlobStore writes content-addressed audit bodies under <data.dir>/audit-blobs.
// In metadata mode (enabled=false) it hashes the input but never creates files.
type BlobStore struct {
	root string
	cfg  config.BlobStoreConfig
	now  func() time.Time

	writeMu sync.Mutex
}

// blobGCMu is process-wide so a manually triggered GC and the daily
// maintenance GC cannot overlap even if they hold different BlobStore values.
var blobGCMu sync.Mutex

// NewBlobStore builds a store for cfg. The blob directory is only created when
// body storage is enabled; metadata mode leaves no empty shell behind.
func NewBlobStore(cfg *config.Config) (*BlobStore, error) {
	if cfg == nil {
		return nil, errors.New("audit: nil config")
	}
	if strings.TrimSpace(cfg.Data.Dir) == "" {
		return nil, errors.New("audit: data.dir is empty")
	}
	bs := cfg.Audit.BlobStore
	if bs.Enabled && !bs.AcknowledgeSensitive {
		return nil, errors.New("audit: blob_store.enabled requires acknowledge_sensitive=true")
	}
	if bs.MaxBlobBytes <= 0 {
		bs.MaxBlobBytes = 10 * 1024 * 1024
	}
	if bs.GCGraceHours <= 0 {
		bs.GCGraceHours = 168
	}
	if bs.GCBatchRows <= 0 {
		bs.GCBatchRows = 1000
	}
	store := &BlobStore{
		root: filepath.Join(cfg.Data.Dir, blobRootName),
		cfg:  bs,
		now:  time.Now,
	}
	if bs.Enabled {
		if err := ensureBlobDir(store.root); err != nil {
			return nil, fmt.Errorf("audit: create blob root: %w", err)
		}
		info, err := os.Lstat(store.root)
		if err != nil {
			return nil, fmt.Errorf("audit: stat blob root: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, fmt.Errorf("audit: blob root is not a real directory: %w", ErrBlobUnsafePath)
		}
	}
	return store, nil
}

// Root returns the absolute or relative blob directory path.
func (b *BlobStore) Root() string { return b.root }

// Enabled reports whether new bodies are written to disk.
func (b *BlobStore) Enabled() bool { return b != nil && b.cfg.Enabled }

// Config returns a copy of the effective blob store configuration.
func (b *BlobStore) Config() config.BlobStoreConfig {
	if b == nil {
		return config.BlobStoreConfig{}
	}
	return b.cfg
}

// Store returns a reference for data. Metadata mode, a disabled category and
// max_blob_bytes overflow all return a metadata-only reference (stored=false)
// without failing the caller; only I/O and configuration errors are returned.
// The input is never logged or embedded in an error.
func (b *BlobStore) Store(ctx context.Context, category, contentType string, data []byte) (BlobRef, error) {
	if b == nil {
		return BlobRef{}, errors.New("audit: nil blob store")
	}
	enabled, err := b.categoryEnabled(category)
	if err != nil {
		return BlobRef{}, err
	}
	if err := ctx.Err(); err != nil {
		return BlobRef{}, fmt.Errorf("audit: store %s blob: %w", category, err)
	}

	sums := hashBlob(data)
	contentType = cleanContentType(contentType)
	ref := BlobRef{
		SHA256:      sums.sha256,
		Size:        int64(len(data)),
		ContentType: contentType,
	}
	if !b.cfg.Enabled || !enabled || int64(len(data)) > b.cfg.MaxBlobBytes {
		return ref, nil
	}

	b.writeMu.Lock()
	defer b.writeMu.Unlock()

	rel := makeBlobRelativePath(sums, int64(len(data)))
	full, err := b.resolve(rel)
	if err != nil {
		return ref, err
	}
	if err := b.ensureSubdir(sums.sha256[:2] + "/" + sums.sha256[2:4]); err != nil {
		return ref, err
	}
	if err := b.checkParents(rel); err != nil {
		return ref, err
	}

	now := b.now()
	ref.Stored = true
	ref.Path = rel
	ref.MD5 = sums.md5
	ref.SHA1 = sums.sha1

	if info, statErr := os.Lstat(full); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return BlobRef{}, fmt.Errorf("audit: existing blob %s: %w", rel, ErrBlobUnsafePath)
		}
		if err := b.touchExisting(full, rel, category, contentType, &sums, info, now); err != nil {
			return BlobRef{}, err
		}
		return ref, nil
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return BlobRef{}, fmt.Errorf("audit: stat blob %s: %w", rel, statErr)
	}

	tmp, err := os.CreateTemp(filepath.Dir(full), ".tmp-*")
	if err != nil {
		return BlobRef{}, fmt.Errorf("audit: create blob temp file: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return BlobRef{}, fmt.Errorf("audit: write blob %s: %w", rel, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return BlobRef{}, fmt.Errorf("audit: sync blob %s: %w", rel, err)
	}
	if err := tmp.Chmod(blobFilePerm); err != nil {
		_ = tmp.Close()
		return BlobRef{}, fmt.Errorf("audit: chmod blob %s: %w", rel, err)
	}
	if err := tmp.Close(); err != nil {
		return BlobRef{}, fmt.Errorf("audit: close blob %s: %w", rel, err)
	}

	if err := os.Rename(tmpPath, full); err != nil {
		// Windows cannot replace an existing file. If another writer won the
		// race, reuse its file instead of failing the audit write.
		if info, statErr := os.Lstat(full); statErr == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
			if err := b.touchExisting(full, rel, category, contentType, &sums, info, now); err != nil {
				return BlobRef{}, err
			}
			return ref, nil
		}
		return BlobRef{}, fmt.Errorf("audit: rename blob %s: %w", rel, err)
	}
	if err := os.Chmod(full, blobFilePerm); err != nil {
		return BlobRef{}, fmt.Errorf("audit: chmod blob %s: %w", rel, err)
	}

	side := BlobSidecar{
		Version:          blobSidecarVer,
		Path:             rel,
		MD5:              sums.md5,
		SHA1:             sums.sha1,
		SHA256:           sums.sha256,
		Size:             int64(len(data)),
		ContentType:      contentType,
		Category:         category,
		CreatedAt:        now.Unix(),
		LastReferencedAt: now.Unix(),
	}
	if err := writeSidecar(full, side); err != nil {
		return BlobRef{}, err
	}
	return ref, nil
}

// StoreBlob is the stable spelling used by job and web integrations; it is an
// alias for Store.
func (b *BlobStore) StoreBlob(ctx context.Context, category, contentType string, data []byte) (BlobRef, error) {
	return b.Store(ctx, category, contentType, data)
}

// StoreFile stores the content of a regular file, preferring a hard link to the
// source (for example data/artifacts/<sha256>) and falling back to a copy when
// the filesystem does not support links. It never modifies the source content.
func (b *BlobStore) StoreFile(ctx context.Context, category, contentType, sourcePath string) (BlobRef, error) {
	if b == nil {
		return BlobRef{}, errors.New("audit: nil blob store")
	}
	enabled, err := b.categoryEnabled(category)
	if err != nil {
		return BlobRef{}, err
	}
	if err := ctx.Err(); err != nil {
		return BlobRef{}, fmt.Errorf("audit: store %s blob: %w", category, err)
	}
	info, err := os.Lstat(sourcePath)
	if err != nil {
		return BlobRef{}, fmt.Errorf("audit: stat blob source: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return BlobRef{}, fmt.Errorf("audit: blob source is not a regular file: %w", ErrBlobUnsafePath)
	}
	f, err := os.Open(sourcePath)
	if err != nil {
		return BlobRef{}, fmt.Errorf("audit: open blob source: %w", err)
	}
	sums, size, err := hashReader(f)
	_ = f.Close()
	if err != nil {
		return BlobRef{}, fmt.Errorf("audit: hash blob source: %w", err)
	}
	contentType = cleanContentType(contentType)
	ref := BlobRef{SHA256: sums.sha256, Size: size, ContentType: contentType}
	if !b.cfg.Enabled || !enabled || size > b.cfg.MaxBlobBytes {
		return ref, nil
	}

	b.writeMu.Lock()
	defer b.writeMu.Unlock()

	rel := makeBlobRelativePath(sums, size)
	full, err := b.resolve(rel)
	if err != nil {
		return ref, err
	}
	if err := b.ensureSubdir(sums.sha256[:2] + "/" + sums.sha256[2:4]); err != nil {
		return ref, err
	}
	if err := b.checkParents(rel); err != nil {
		return ref, err
	}
	now := b.now()
	ref.Stored = true
	ref.Path = rel
	ref.MD5 = sums.md5
	ref.SHA1 = sums.sha1

	if existing, statErr := os.Lstat(full); statErr == nil {
		if existing.Mode()&os.ModeSymlink != 0 || !existing.Mode().IsRegular() {
			return BlobRef{}, fmt.Errorf("audit: existing blob %s: %w", rel, ErrBlobUnsafePath)
		}
		if err := b.touchExisting(full, rel, category, contentType, &sums, existing, now); err != nil {
			return BlobRef{}, err
		}
		return ref, nil
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return BlobRef{}, fmt.Errorf("audit: stat blob %s: %w", rel, statErr)
	}

	if err := os.Link(sourcePath, full); err != nil {
		if existing, statErr := os.Lstat(full); statErr == nil && existing.Mode().IsRegular() && existing.Mode()&os.ModeSymlink == 0 {
			if err := b.touchExisting(full, rel, category, contentType, &sums, existing, now); err != nil {
				return BlobRef{}, err
			}
			return ref, nil
		}
		if err := copyFileAtomic(sourcePath, full); err != nil {
			return BlobRef{}, fmt.Errorf("audit: copy blob %s: %w", rel, err)
		}
	} else if err := os.Chmod(full, blobFilePerm); err != nil {
		return BlobRef{}, fmt.Errorf("audit: chmod blob %s: %w", rel, err)
	}

	side := BlobSidecar{
		Version:          blobSidecarVer,
		Path:             rel,
		MD5:              sums.md5,
		SHA1:             sums.sha1,
		SHA256:           sums.sha256,
		Size:             size,
		ContentType:      contentType,
		Category:         category,
		CreatedAt:        now.Unix(),
		LastReferencedAt: now.Unix(),
	}
	if err := writeSidecar(full, side); err != nil {
		return BlobRef{}, err
	}
	return ref, nil
}

// Open opens a stored reference. Metadata-only refs return ErrBlobNotStored.
func (b *BlobStore) Open(ref BlobRef) (*BlobReader, error) {
	if !ref.Stored || strings.TrimSpace(ref.Path) == "" {
		return nil, ErrBlobNotStored
	}
	return b.OpenPath(ref.Path)
}

// OpenPath validates rel against the strict blob path format, rejects symlinks
// and non-regular files, then opens the file and re-checks it to close the
// Lstat/Open TOCTOU window.
func (b *BlobStore) OpenPath(rel string) (*BlobReader, error) {
	if b == nil {
		return nil, errors.New("audit: nil blob store")
	}
	full, err := b.resolve(rel)
	if err != nil {
		return nil, err
	}
	if err := b.checkParents(rel); err != nil {
		return nil, err
	}
	info, err := os.Lstat(full)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrBlobNotFound
		}
		return nil, fmt.Errorf("audit: stat blob: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, ErrBlobUnsafePath
	}
	f, err := os.Open(full)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrBlobNotFound
		}
		return nil, fmt.Errorf("audit: open blob: %w", err)
	}
	opened, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("audit: stat opened blob: %w", err)
	}
	if opened.Mode()&os.ModeSymlink != 0 || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		_ = f.Close()
		return nil, ErrBlobUnsafePath
	}

	side, _ := readSidecarFile(full)
	sha := side.SHA256
	if sha == "" {
		sha = sha256FromBlobPath(rel)
	}
	contentType := cleanContentType(side.ContentType)
	return &BlobReader{
		File:        f,
		Path:        rel,
		Size:        opened.Size(),
		SHA256:      sha,
		ContentType: contentType,
		ModTime:     opened.ModTime(),
	}, nil
}

// Sidecar returns metadata for a stored path after validating the path.
func (b *BlobStore) Sidecar(rel string) (BlobSidecar, error) {
	if b == nil {
		return BlobSidecar{}, errors.New("audit: nil blob store")
	}
	full, err := b.resolve(rel)
	if err != nil {
		return BlobSidecar{}, err
	}
	if err := b.checkParents(rel); err != nil {
		return BlobSidecar{}, err
	}
	side, err := readSidecarFile(full)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return BlobSidecar{}, ErrBlobNotFound
		}
		return BlobSidecar{}, err
	}
	return side, nil
}

// CopyTo writes an opened blob to w without changing audit metadata. It is a
// small convenience for CLI tools and tests; web handlers can use BlobReader
// with http.ServeContent for Range support.
func (r *BlobReader) CopyTo(w io.Writer) (int64, error) {
	if r == nil || r.File == nil {
		return 0, errors.New("audit: nil blob reader")
	}
	if _, err := r.File.Seek(0, io.SeekStart); err != nil {
		return 0, fmt.Errorf("audit: seek blob: %w", err)
	}
	return io.Copy(w, r.File)
}

func (b *BlobStore) categoryEnabled(category string) (bool, error) {
	switch category {
	case CategoryUpstreamRaw, CategoryUpstreamConverted:
		return b.cfg.StoreUpstreamBody, nil
	case CategoryDownload:
		return b.cfg.StoreDownloadBody, nil
	case CategoryHTTP, CategoryHTTPRequest, CategoryHTTPResponse:
		return b.cfg.StoreHTTPBody, nil
	default:
		return false, fmt.Errorf("%w: %q", ErrUnknownBlobCategory, category)
	}
}

// resolve turns a strict relative blob path into a path under root and rejects
// absolute paths, "..", backslashes and symlink-style escapes before I/O.
func (b *BlobStore) resolve(rel string) (string, error) {
	rel = strings.TrimSpace(rel)
	if rel == "" || strings.ContainsAny(rel, "\\\x00") || filepath.IsAbs(rel) {
		return "", ErrBlobInvalidPath
	}
	if !blobPathPattern.MatchString(rel) {
		return "", ErrBlobInvalidPath
	}
	full := filepath.Join(b.root, filepath.FromSlash(rel))
	rootAbs, err := filepath.Abs(b.root)
	if err != nil {
		return "", fmt.Errorf("audit: resolve blob root: %w", err)
	}
	fullAbs, err := filepath.Abs(full)
	if err != nil {
		return "", fmt.Errorf("audit: resolve blob path: %w", err)
	}
	within, err := filepath.Rel(rootAbs, fullAbs)
	if err != nil {
		return "", fmt.Errorf("audit: check blob path: %w", err)
	}
	if within == ".." || strings.HasPrefix(within, ".."+string(filepath.Separator)) || filepath.IsAbs(within) {
		return "", fmt.Errorf("%w: path escapes blob root", ErrBlobUnsafePath)
	}
	return full, nil
}

func (b *BlobStore) touchExisting(full, rel, category, contentType string, sums *blobHashes, info os.FileInfo, now time.Time) error {
	if err := os.Chmod(full, blobFilePerm); err != nil {
		return fmt.Errorf("audit: chmod existing blob %s: %w", rel, err)
	}
	side, err := readSidecarFile(full)
	rebuild := errors.Is(err, os.ErrNotExist)
	if err != nil && !rebuild {
		// A corrupt sidecar must not make future stores fail. Rebuild it unless
		// the sidecar path itself is unsafe.
		if errors.Is(err, ErrBlobUnsafePath) {
			return fmt.Errorf("audit: read sidecar %s: %w", rel, err)
		}
		rebuild = true
	}
	if rebuild {
		created := info.ModTime().Unix()
		if created <= 0 {
			created = now.Unix()
		}
		side = BlobSidecar{
			Version:          blobSidecarVer,
			Path:             rel,
			MD5:              sums.md5,
			SHA1:             sums.sha1,
			SHA256:           sums.sha256,
			Size:             info.Size(),
			ContentType:      contentType,
			Category:         category,
			CreatedAt:        created,
			LastReferencedAt: now.Unix(),
		}
	} else {
		side.LastReferencedAt = now.Unix()
		if side.Path == "" {
			side.Path = rel
		}
		if side.SHA256 == "" {
			side.SHA256 = sums.sha256
		}
	}
	if err := writeSidecar(full, side); err != nil {
		return err
	}
	// Touch the body so the GC's max(mtime, last_referenced_at) check sees the
	// reuse even if the sidecar is lost. A failed touch is not fatal because the
	// sidecar timestamp is authoritative.
	_ = os.Chtimes(full, now, now)
	return nil
}

type blobHashes struct {
	md5    string
	sha1   string
	sha256 string
}

func hashReader(r io.Reader) (blobHashes, int64, error) {
	hMD5 := md5.New()
	hSHA1 := sha1.New()
	hSHA256 := sha256.New()
	n, err := io.Copy(io.MultiWriter(hMD5, hSHA1, hSHA256), r)
	if err != nil {
		return blobHashes{}, n, err
	}
	return blobHashes{
		md5:    hex.EncodeToString(hMD5.Sum(nil)),
		sha1:   hex.EncodeToString(hSHA1.Sum(nil)),
		sha256: hex.EncodeToString(hSHA256.Sum(nil)),
	}, n, nil
}

func copyFileAtomic(source, target string) error {
	src, err := os.Open(source)
	if err != nil {
		return err
	}
	defer src.Close()
	tmp, err := os.CreateTemp(filepath.Dir(target), ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if _, err := io.Copy(tmp, src); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(blobFilePerm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return err
	}
	return os.Chmod(target, blobFilePerm)
}

func hashBlob(data []byte) blobHashes {
	sum256 := sha256.Sum256(data)
	sum1 := sha1.Sum(data)
	sumMD5 := md5.Sum(data)
	return blobHashes{
		md5:    hex.EncodeToString(sumMD5[:]),
		sha1:   hex.EncodeToString(sum1[:]),
		sha256: hex.EncodeToString(sum256[:]),
	}
}

func makeBlobRelativePath(h blobHashes, size int64) string {
	name := fmt.Sprintf("%s_%s_%s_%d.bin", h.md5, h.sha1, h.sha256, size)
	return filepath.ToSlash(filepath.Join(h.sha256[:2], h.sha256[2:4], name))
}

func sha256FromBlobPath(rel string) string {
	base := filepath.Base(rel)
	base = strings.TrimSuffix(base, ".bin")
	parts := strings.Split(base, "_")
	if len(parts) != 4 {
		return ""
	}
	if len(parts[2]) == 64 {
		return parts[2]
	}
	return ""
}

func cleanContentType(ct string) string {
	ct = strings.TrimSpace(ct)
	if strings.ContainsAny(ct, "\r\n") {
		return ""
	}
	if len(ct) > 512 {
		return ct[:512]
	}
	return ct
}

func ensureBlobDir(dir string) error {
	if err := os.MkdirAll(dir, blobDirPerm); err != nil {
		return err
	}
	return os.Chmod(dir, blobDirPerm)
}

// ensureSubdir creates the two content-addressed directories one component at
// a time and refuses to traverse a symlink planted in the blob tree.
func (b *BlobStore) ensureSubdir(relDir string) error {
	if err := ensureBlobDir(b.root); err != nil {
		return fmt.Errorf("audit: create blob root: %w", err)
	}
	cur := b.root
	for _, part := range strings.Split(filepath.ToSlash(relDir), "/") {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			if err := os.Mkdir(cur, blobDirPerm); err != nil && !errors.Is(err, os.ErrExist) {
				return fmt.Errorf("audit: create blob directory: %w", err)
			}
			info, err = os.Lstat(cur)
		}
		if err != nil {
			return fmt.Errorf("audit: stat blob directory: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("audit: blob directory is not a real directory: %w", ErrBlobUnsafePath)
		}
		if err := os.Chmod(cur, blobDirPerm); err != nil {
			return fmt.Errorf("audit: chmod blob directory: %w", err)
		}
	}
	return nil
}

// checkParents rejects a symlink or non-directory in any path component below
// the blob root before the final Lstat/Open.
func (b *BlobStore) checkParents(rel string) error {
	parts := strings.Split(rel, "/")
	cur := b.root
	for i := 0; i < len(parts)-1; i++ {
		cur = filepath.Join(cur, parts[i])
		info, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return ErrBlobNotFound
			}
			return fmt.Errorf("audit: stat blob directory: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return ErrBlobUnsafePath
		}
	}
	return nil
}

func sidecarPath(binPath string) string {
	return strings.TrimSuffix(binPath, ".bin") + ".json"
}

func readSidecarFile(binPath string) (BlobSidecar, error) {
	var side BlobSidecar
	path := sidecarPath(binPath)
	info, err := os.Lstat(path)
	if err != nil {
		return side, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return side, fmt.Errorf("audit: unsafe sidecar: %w", ErrBlobUnsafePath)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return side, err
	}
	if err := json.Unmarshal(raw, &side); err != nil {
		return side, fmt.Errorf("audit: decode sidecar: %w", err)
	}
	return side, nil
}

func writeSidecar(binPath string, side BlobSidecar) error {
	raw, err := json.MarshalIndent(side, "", "  ")
	if err != nil {
		return fmt.Errorf("audit: encode sidecar: %w", err)
	}
	if err := writeFileAtomic(sidecarPath(binPath), raw, blobFilePerm); err != nil {
		return fmt.Errorf("audit: write sidecar: %w", err)
	}
	return nil
}

// writeFileAtomic writes data to a temp file in the same directory and renames
// it into place so readers never observe a half-written sidecar.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*.json")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	return os.Chmod(path, perm)
}
