package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"jms2c/internal/store"
)

const (
	// maxAuditScanBatch is the hard cap of store.AuditLogRepo.List. The
	// configured gc_batch_rows is clamped to this value.
	maxAuditScanBatch = 200
	// maxBlobReferences guards the in-memory reference set. The spec suggests
	// aborting around two million paths and shortening the audit retention.
	maxBlobReferences = 2_000_000
)

var (
	// ErrGCAlreadyRunning is returned when a second GC starts before the first
	// one finishes. The manual web trigger can map it to 409.
	ErrGCAlreadyRunning = errors.New("audit: blob GC already running")
	// ErrCorruptAuditDetail means at least one audit_logs.detail_json could not
	// be parsed. The GC deletes nothing in that run because a corrupt row may
	// reference any candidate.
	ErrCorruptAuditDetail = errors.New("audit: corrupt audit detail_json; blob deletion skipped")
	// ErrTooManyBlobReferences aborts the GC when the reference set grows past
	// the in-memory guard.
	ErrTooManyBlobReferences = errors.New("audit: too many blob references")
	// ErrAuditSnapshotChanged means audit_logs changed while it was being
	// paged. The GC deletes nothing and asks the caller to retry later.
	ErrAuditSnapshotChanged = errors.New("audit: audit_logs changed during blob GC scan")
)

// GCStats is written to the system.blob_gc.run audit row.
type GCStats struct {
	Candidates        int     `json:"candidate_count"`
	Deleted           int     `json:"deleted_count"`
	SkippedReferenced int     `json:"skipped_referenced"`
	SkippedYoung      int     `json:"skipped_young"`
	BytesReclaimed    int64   `json:"bytes_reclaimed"`
	DurationMs        int64   `json:"duration_ms"`
	MalformedDetails  int     `json:"malformed_details,omitempty"`
	MalformedAuditIDs []int64 `json:"malformed_audit_ids,omitempty"`

	// Skipped and Reason are in-process hints for the maintenance runner; they
	// are not persisted.
	Skipped bool   `json:"-"`
	Reason  string `json:"-"`
}

// BlobRefSource yields audit detail_json values in batches. StoreBlobRefSource
// is the production implementation; tests can supply a deterministic source.
type BlobRefSource interface {
	EachDetail(ctx context.Context, batchRows int, fn func(id int64, detailJSON string) error) error
}

// StoreBlobRefSource pages audit_logs through the store repository. The
// repository caps one page at 200 rows, so batchRows above that are clamped.
type StoreBlobRefSource struct {
	repo store.AuditLogRepo
}

// NewStoreBlobRefSource builds a source backed by st.AuditLogs().
func NewStoreBlobRefSource(st *store.Store) *StoreBlobRefSource {
	if st == nil {
		return &StoreBlobRefSource{}
	}
	return &StoreBlobRefSource{repo: st.AuditLogs()}
}

// NewAuditLogBlobRefSource builds a source from an explicit repository.
func NewAuditLogBlobRefSource(repo store.AuditLogRepo) *StoreBlobRefSource {
	return &StoreBlobRefSource{repo: repo}
}

// EachDetail pages audit_logs newest first. It aborts if the total row count
// changes between pages, because offset paging can then skip a row that still
// references a candidate blob.
func (s *StoreBlobRefSource) EachDetail(ctx context.Context, batchRows int, fn func(id int64, detailJSON string) error) error {
	if s == nil || s.repo == nil {
		return errors.New("audit: nil audit log repository")
	}
	if batchRows <= 0 || batchRows > maxAuditScanBatch {
		batchRows = maxAuditScanBatch
	}
	offset := 0
	total := -1
	for {
		rows, count, err := s.repo.List(ctx, store.AuditLogFilter{Limit: batchRows, Offset: offset})
		if err != nil {
			return fmt.Errorf("audit: scan audit_logs: %w", err)
		}
		if total < 0 {
			total = count
		} else if count != total {
			return ErrAuditSnapshotChanged
		}
		for i := range rows {
			if err := fn(rows[i].ID, rows[i].DetailJSON); err != nil {
				return err
			}
		}
		if len(rows) == 0 || offset+len(rows) >= total {
			return nil
		}
		offset += len(rows)
	}
}

type blobCandidate struct {
	rel  string
	full string
}

// RunGC deletes unreferenced bodies older than gc_grace_hours. It returns
// ErrGCAlreadyRunning instead of waiting, and it performs no deletion when the
// audit scan fails, changes shape, or contains malformed JSON.
func (b *BlobStore) RunGC(ctx context.Context, source BlobRefSource) (stats GCStats, err error) {
	if b == nil {
		return stats, errors.New("audit: nil blob store")
	}
	if !b.cfg.GCEnabled {
		stats.Skipped = true
		stats.Reason = "disabled"
		return stats, nil
	}
	if source == nil {
		return stats, errors.New("audit: nil blob reference source")
	}
	if !blobGCMu.TryLock() {
		return stats, ErrGCAlreadyRunning
	}
	defer blobGCMu.Unlock()

	started := time.Now()
	defer func() { stats.DurationMs = time.Since(started).Milliseconds() }()

	now := b.now()
	grace := time.Duration(b.cfg.GCGraceHours) * time.Hour
	cutoff := now.Add(-grace)

	candidates, skippedYoung, err := b.listCandidates(ctx, cutoff)
	if err != nil {
		return stats, err
	}
	stats.Candidates = len(candidates)
	stats.SkippedYoung = skippedYoung
	if len(candidates) == 0 {
		return stats, nil
	}

	refs := make(map[string]struct{}, len(candidates))
	malformed := 0
	var malformedIDs []int64
	err = source.EachDetail(ctx, b.cfg.GCBatchRows, func(id int64, detailJSON string) error {
		if strings.TrimSpace(detailJSON) == "" {
			return nil
		}
		bad, err := collectBlobPaths(detailJSON, refs)
		if err != nil {
			return err
		}
		if bad {
			malformed++
			if len(malformedIDs) < 50 {
				malformedIDs = append(malformedIDs, id)
			}
		}
		return nil
	})
	if err != nil {
		return stats, fmt.Errorf("audit: collect blob references: %w", err)
	}
	stats.MalformedDetails = malformed
	stats.MalformedAuditIDs = malformedIDs
	if malformed > 0 {
		return stats, fmt.Errorf("%w: %d malformed detail_json rows (first ids %v)", ErrCorruptAuditDetail, malformed, malformedIDs)
	}

	var errs []error
	for _, c := range candidates {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		if _, ok := refs[c.rel]; ok {
			stats.SkippedReferenced++
			continue
		}
		info, err := os.Lstat(c.full)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			errs = append(errs, fmt.Errorf("audit: stat blob %s: %w", c.rel, err))
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		lastRef := sidecarLastReferenced(c.full)
		effective := info.ModTime()
		if lastRef.After(effective) {
			effective = lastRef
		}
		if effective.After(cutoff) {
			stats.SkippedYoung++
			continue
		}
		if err := os.Remove(c.full); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			errs = append(errs, fmt.Errorf("audit: delete blob %s: %w", c.rel, err))
			continue
		}
		stats.Deleted++
		stats.BytesReclaimed += info.Size()
		if err := os.Remove(sidecarPath(c.full)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("audit: delete blob sidecar %s: %w", c.rel, err))
		}
	}
	return stats, errors.Join(errs...)
}

func (b *BlobStore) listCandidates(ctx context.Context, cutoff time.Time) ([]blobCandidate, int, error) {
	info, err := os.Lstat(b.root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, nil
		}
		return nil, 0, fmt.Errorf("audit: stat blob root: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, 0, fmt.Errorf("audit: blob root is not a real directory: %w", ErrBlobUnsafePath)
	}

	var candidates []blobCandidate
	skippedYoung := 0
	err = filepath.WalkDir(b.root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !strings.HasSuffix(d.Name(), ".bin") {
			return nil
		}
		entryInfo, err := d.Info()
		if err != nil {
			return err
		}
		if !entryInfo.Mode().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(b.root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !blobPathPattern.MatchString(rel) {
			return nil
		}
		effective := entryInfo.ModTime()
		if last := sidecarLastReferenced(path); last.After(effective) {
			effective = last
		}
		if effective.After(cutoff) {
			skippedYoung++
			return nil
		}
		candidates = append(candidates, blobCandidate{rel: rel, full: path})
		return nil
	})
	if err != nil {
		return nil, skippedYoung, fmt.Errorf("audit: scan blob root: %w", err)
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].rel < candidates[j].rel })
	return candidates, skippedYoung, nil
}

func sidecarLastReferenced(binPath string) time.Time {
	side, err := readSidecarFile(binPath)
	if err != nil || side.LastReferencedAt <= 0 {
		return time.Time{}
	}
	return time.Unix(side.LastReferencedAt, 0)
}

// collectBlobPaths walks a detail_json document and records every strict blob
// path. It accepts both the {"blob":{"path":...}} wrapper and flat reference
// objects such as raw_blob/converted_blob. It reports whether the document was
// valid JSON; a malformed row makes the caller skip all deletions.
func collectBlobPaths(detailJSON string, out map[string]struct{}) (bool, error) {
	var doc any
	if err := json.Unmarshal([]byte(detailJSON), &doc); err != nil {
		return true, nil
	}
	add := func(path string) error {
		if !blobPathPattern.MatchString(path) {
			return nil
		}
		if _, ok := out[path]; ok {
			return nil
		}
		if len(out) >= maxBlobReferences {
			return ErrTooManyBlobReferences
		}
		out[path] = struct{}{}
		return nil
	}
	if err := walkBlobRefs(doc, add); err != nil {
		return false, err
	}
	return false, nil
}

func walkBlobRefs(v any, add func(string) error) error {
	switch node := v.(type) {
	case map[string]any:
		for key, child := range node {
			switch key {
			case "path", "blob_path", "blobPath":
				if path, ok := child.(string); ok {
					if err := add(path); err != nil {
						return err
					}
				}
			}
			if err := walkBlobRefs(child, add); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range node {
			if err := walkBlobRefs(child, add); err != nil {
				return err
			}
		}
	}
	return nil
}

// extractBlobRefs returns the blob reference objects found in a business map.
// It is used by Entry.DetailJSON to keep GC-critical references when the 64KB
// detail limit forces truncation.
func extractBlobRefs(business map[string]any) []map[string]any {
	var refs []map[string]any
	addRef := func(ref BlobRef) {
		if !ref.Stored || !blobPathPattern.MatchString(ref.Path) || len(refs) >= 64 {
			return
		}
		refs = append(refs, map[string]any{
			"stored":              true,
			"path":                ref.Path,
			"md5":                 ref.MD5,
			"sha1":                ref.SHA1,
			"sha256":              ref.SHA256,
			"size":                ref.Size,
			"content_type":        ref.ContentType,
			"artifact_version_id": ref.ArtifactVersionID,
		})
	}
	var walk func(any)
	walk = func(v any) {
		switch node := v.(type) {
		case BlobRef:
			addRef(node)
		case *BlobRef:
			if node != nil {
				addRef(*node)
			}
		case map[string]any:
			if path, ok := node["path"].(string); ok && blobPathPattern.MatchString(path) {
				ref := map[string]any{"path": path}
				for _, key := range []string{"stored", "md5", "sha1", "sha256", "size", "content_type", "category", "artifact_version_id"} {
					if val, ok := node[key]; ok {
						ref[key] = val
					}
				}
				refs = append(refs, ref)
				if len(refs) >= 64 {
					return
				}
			}
			for _, child := range node {
				walk(child)
				if len(refs) >= 64 {
					return
				}
			}
		case []any:
			for _, child := range node {
				walk(child)
				if len(refs) >= 64 {
					return
				}
			}
		}
	}
	// Convert structs (for example []BlobRef) through JSON so the extractor does
	// not depend on the exact Go types a caller used in business fields.
	if raw, err := json.Marshal(business); err == nil {
		var decoded any
		if json.Unmarshal(raw, &decoded) == nil {
			walk(decoded)
			return refs
		}
	}
	walk(business)
	return refs
}

// SetBlobStore attaches a body store to the recorder. It is safe to call once
// during startup before requests or jobs run.
func (r *Recorder) SetBlobStore(bs *BlobStore) {
	if r != nil {
		r.blobStore = bs
	}
}

// BlobStore returns the attached body store, or nil in metadata deployments.
func (r *Recorder) BlobStore() *BlobStore {
	if r == nil {
		return nil
	}
	return r.blobStore
}

// StoreBlob is the integration API for jobs and handlers. It delegates to the
// attached BlobStore; metadata mode still returns a hashed reference.
func (r *Recorder) StoreBlob(ctx context.Context, category, contentType string, data []byte) (BlobRef, error) {
	if r == nil || r.blobStore == nil {
		return BlobRef{}, errors.New("audit: blob store is not configured")
	}
	return r.blobStore.Store(ctx, category, contentType, data)
}

// RunBlobGC runs the body GC for the attached store and writes one
// system.blob_gc.run audit row with the statistics. A disabled GC returns a
// skipped result and writes nothing.
func (r *Recorder) RunBlobGC(ctx context.Context) (GCStats, error) {
	if r == nil || r.blobStore == nil {
		return GCStats{}, errors.New("audit: blob store is not configured")
	}
	var source BlobRefSource
	if r.st != nil {
		source = NewStoreBlobRefSource(r.st)
	}
	stats, gcErr := r.blobStore.RunGC(ctx, source)
	if stats.Skipped {
		return stats, gcErr
	}

	e := NewEntry(nil, "", "", "")
	e.SetType(TypeSystemBlobGCRun)
	e.SetSource("system")
	e.SetTarget("system", "blob_gc", "")
	e.SetBusiness("candidate_count", stats.Candidates)
	e.SetBusiness("deleted_count", stats.Deleted)
	e.SetBusiness("skipped_referenced", stats.SkippedReferenced)
	e.SetBusiness("skipped_young", stats.SkippedYoung)
	e.SetBusiness("bytes_reclaimed", stats.BytesReclaimed)
	e.SetBusiness("duration_ms", stats.DurationMs)
	if len(stats.MalformedAuditIDs) > 0 {
		e.SetBusiness("malformed_audit_ids", stats.MalformedAuditIDs)
	}
	if gcErr != nil {
		e.SetResult(ResultFailed)
		e.SetReason(gcFailureReason(gcErr))
		e.SetError(gcErr)
	} else {
		e.SetResult(ResultOK)
	}
	e.Finalize(0, 0, stats.DurationMs)

	if err := r.WriteEntry(ctx, e); err != nil {
		return stats, errors.Join(gcErr, fmt.Errorf("audit: write blob GC audit: %w", err))
	}
	return stats, gcErr
}

func gcFailureReason(err error) string {
	switch {
	case errors.Is(err, ErrCorruptAuditDetail):
		return "corrupt_detail_json"
	case errors.Is(err, ErrAuditSnapshotChanged):
		return "audit_changed"
	case errors.Is(err, ErrTooManyBlobReferences):
		return "too_many_references"
	case errors.Is(err, ErrGCAlreadyRunning):
		return "already_running"
	default:
		return "gc_error"
	}
}
