package artifact

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"jms2c/internal/store"
)

// BackfillStorageRefs fills artifact_versions.storage_ref for rows written
// before the R3 upgrade. It reads each object once (deduplicated by backend and
// key), recomputes sha256/size, verifies them against the existing columns and
// writes the canonical local/current-backend reference. Missing objects and
// hash mismatches fail the whole call so a caller can refuse to start.
//
// The function is idempotent: a syntactically valid existing reference is
// skipped. The returned count is the number of rows updated.
func (m *Manager) BackfillStorageRefs(ctx context.Context) (int, error) {
	if m == nil || m.db == nil {
		return 0, errors.New("artifact: backfill requires a database")
	}
	records, err := m.db.ListArtifactVersionRecords(ctx)
	if err != nil {
		return 0, fmt.Errorf("artifact: list versions: %w", err)
	}

	facts := make(map[string]objectFacts)
	contentTypes := make(map[int64]string)
	type update struct {
		id   int64
		sha  string
		size int64
		ref  *store.StorageRef
	}
	var updates []update

	for i := range records {
		rec := &records[i]
		if rec.StorageRef != nil {
			if err := rec.StorageRef.Validate(); err == nil {
				continue
			}
		}
		backend := rec.StorageBackend
		if backend == "" {
			backend = "local"
		}
		memoKey := backend + "|" + rec.SHA256
		if rec.SHA256 == "" {
			memoKey = backend + "|" + rec.StorageKey
		}
		fact, ok := facts[memoKey]
		if !ok {
			fact, err = m.fingerprintVersion(ctx, rec, backend)
			if err != nil {
				return 0, err
			}
			facts[memoKey] = fact
		}
		if rec.SHA256 != "" && !strings.EqualFold(rec.SHA256, fact.sha256) {
			return 0, fmt.Errorf("artifact: version %d sha256 mismatch: database %s, object %s",
				rec.ID, rec.SHA256, fact.sha256)
		}
		if rec.Size != fact.size {
			return 0, fmt.Errorf("artifact: version %d size mismatch: database %d, object %d",
				rec.ID, rec.Size, fact.size)
		}

		contentType, seen := contentTypes[rec.ArtifactID]
		if !seen {
			if artifact, getErr := m.db.Artifacts().GetByID(ctx, rec.ArtifactID); getErr == nil {
				contentType = artifact.ContentType
			}
			contentTypes[rec.ArtifactID] = contentType
		}
		updates = append(updates, update{
			id:   rec.ID,
			sha:  fact.sha256,
			size: fact.size,
			ref:  m.newStorageRef(backend, fact.sha256, fact.size, contentType),
		})
	}
	if len(updates) == 0 {
		return 0, nil
	}
	if err := m.db.InTx(ctx, func(tx *store.Tx) error {
		for _, u := range updates {
			if err := tx.UpdateVersionLocation(ctx, u.id, u.sha, u.size, u.ref); err != nil {
				return fmt.Errorf("artifact: update version %d: %w", u.id, err)
			}
		}
		return nil
	}); err != nil {
		return 0, err
	}
	return len(updates), nil
}

// fingerprintVersion locates and hashes the object that belongs to one legacy
// version. Local rows try the canonical artifacts/<sha256> path first and then
// the historical storage_key (including old sharded layouts).
type objectFacts struct {
	sha256 string
	size   int64
}

func (m *Manager) fingerprintVersion(ctx context.Context, rec *store.ArtifactVersionRecord, backend string) (objectFacts, error) {
	var result objectFacts
	switch backend {
	case "local":
		if m.root == "" {
			return result, fmt.Errorf("artifact: version %d needs the local backend but no local root is configured", rec.ID)
		}
		var candidates []string
		if rec.SHA256 != "" {
			candidates = append(candidates, filepath.Join(m.root, rec.SHA256))
		}
		if rec.StorageKey != "" {
			rel := filepath.FromSlash(rec.StorageKey)
			if filepath.IsLocal(rel) {
				candidates = append(candidates, filepath.Join(m.root, rel))
				candidates = append(candidates, filepath.Join(m.root, "artifacts", rel))
			}
		}
		if rec.StorageRef != nil && rec.StorageRef.Key != "" {
			rel := filepath.FromSlash(rec.StorageRef.Key)
			if filepath.IsLocal(rel) {
				candidates = append(candidates, filepath.Join(m.root, rel))
			}
		}
		seen := make(map[string]struct{}, len(candidates))
		for _, candidate := range candidates {
			if _, ok := seen[candidate]; ok {
				continue
			}
			seen[candidate] = struct{}{}
			info, err := os.Lstat(candidate)
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			sum, size, err := hashFile(candidate)
			if err != nil {
				return result, fmt.Errorf("artifact: hash version %d object %s: %w", rec.ID, candidate, err)
			}
			return objectFacts{sha256: sum, size: size}, nil
		}
		return result, fmt.Errorf("artifact: version %d object is missing from the local artifacts directory", rec.ID)
	case "s3":
		target := m.resolver.Store(backend)
		if target == nil {
			return result, fmt.Errorf("artifact: version %d needs the s3 backend but it is not configured", rec.ID)
		}
		key := rec.StorageKey
		if key == "" {
			key = rec.SHA256
		}
		reader, err := target.Open(ctx, key, -1, -1)
		if err != nil {
			return result, fmt.Errorf("artifact: open version %d object %s: %w", rec.ID, key, err)
		}
		defer reader.Close()
		h := sha256.New()
		size, err := io.Copy(h, reader)
		if err != nil {
			return result, fmt.Errorf("artifact: read version %d object %s: %w", rec.ID, key, err)
		}
		return objectFacts{sha256: hex.EncodeToString(h.Sum(nil)), size: size}, nil
	default:
		return result, fmt.Errorf("artifact: version %d has unsupported backend %q", rec.ID, backend)
	}
}

func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	size, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), size, nil
}
