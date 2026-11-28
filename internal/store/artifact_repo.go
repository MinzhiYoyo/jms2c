package store

import (
	"context"
	"database/sql"
	"errors"
)

func (r *artifactRepo) Upsert(ctx context.Context, a *Artifact) (*Artifact, error) {
	var id int64
	err := r.db.QueryRowContext(ctx,
		`SELECT id FROM artifacts WHERE slug=?`, a.Slug).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		res, err := r.db.ExecContext(ctx,
			`INSERT INTO artifacts (slug, filename, content_type, current_version_id) VALUES (?, ?, ?, ?)`,
			a.Slug, a.Filename, a.ContentType, a.CurrentVersionID)
		if err != nil {
			return nil, err
		}
		id, _ = res.LastInsertId()
		a.ID = id
		return r.GetBySlug(ctx, a.Slug)
	}
	if err != nil {
		return nil, err
	}
	_, err = r.db.ExecContext(ctx,
		`UPDATE artifacts SET filename=?, content_type=? WHERE id=?`, a.Filename, a.ContentType, id)
	if err != nil {
		return nil, err
	}
	a.ID = id
	return r.GetBySlug(ctx, a.Slug)
}

func (r *artifactRepo) GetBySlug(ctx context.Context, slug string) (*Artifact, error) {
	var a Artifact
	var cv sql.NullInt64
	err := r.db.QueryRowContext(ctx,
		`SELECT id, slug, filename, content_type, current_version_id FROM artifacts WHERE slug=?`, slug).Scan(&a.ID, &a.Slug, &a.Filename, &a.ContentType, &cv)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if cv.Valid {
		a.CurrentVersionID = &cv.Int64
	}
	return &a, err
}

func (r *artifactRepo) GetByID(ctx context.Context, id int64) (*Artifact, error) {
	var a Artifact
	var cv sql.NullInt64
	err := r.db.QueryRowContext(ctx,
		`SELECT id, slug, filename, content_type, current_version_id FROM artifacts WHERE id=?`, id).Scan(&a.ID, &a.Slug, &a.Filename, &a.ContentType, &cv)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if cv.Valid {
		a.CurrentVersionID = &cv.Int64
	}
	return &a, err
}

func (r *artifactRepo) List(ctx context.Context) ([]Artifact, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT id, slug, filename, content_type, current_version_id FROM artifacts ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Artifact
	for rows.Next() {
		var a Artifact
		var cv sql.NullInt64
		if err := rows.Scan(&a.ID, &a.Slug, &a.Filename, &a.ContentType, &cv); err != nil {
			return nil, err
		}
		if cv.Valid {
			a.CurrentVersionID = &cv.Int64
		}
		list = append(list, a)
	}
	return list, nil
}

func (r *artifactRepo) CurrentVersion(ctx context.Context, artifactID int64) (*ArtifactVersion, error) {
	return r.queryVersion(ctx, `SELECT v.id, v.artifact_id, v.run_id, v.sha256, v.size, v.storage_key, v.summary_json, v.created_at, COALESCE(v.storage_ref,'') FROM artifact_versions v JOIN artifacts a ON a.current_version_id=v.id WHERE a.id=?`, artifactID)
}

func (r *artifactRepo) VersionByID(ctx context.Context, id int64) (*ArtifactVersion, error) {
	return r.queryVersion(ctx, `SELECT id, artifact_id, run_id, sha256, size, storage_key, summary_json, created_at, COALESCE(storage_ref,'') FROM artifact_versions WHERE id=?`, id)
}

func (r *artifactRepo) VersionByHash(ctx context.Context, artifactID int64, sha256 string) (*ArtifactVersion, error) {
	return r.queryVersion(ctx, `SELECT id, artifact_id, run_id, sha256, size, storage_key, summary_json, created_at, COALESCE(storage_ref,'') FROM artifact_versions WHERE artifact_id=? AND sha256=?`, artifactID, sha256)
}

func (r *artifactRepo) VersionsByRun(ctx context.Context, runID int64) ([]ArtifactVersion, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT id, artifact_id, run_id, sha256, size, storage_key, summary_json, created_at, COALESCE(storage_ref,'') FROM artifact_versions WHERE run_id=? ORDER BY created_at DESC`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanVersions(rows)
}

func (r *artifactRepo) ListVersions(ctx context.Context, artifactID int64) ([]ArtifactVersion, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT id, artifact_id, run_id, sha256, size, storage_key, summary_json, created_at, COALESCE(storage_ref,'') FROM artifact_versions WHERE artifact_id=? ORDER BY created_at DESC`, artifactID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanVersions(rows)
}

func (r *artifactRepo) CreateVersion(ctx context.Context, v *ArtifactVersion) (int64, error) {
	refJSON, err := v.StorageRef.Marshal()
	if err != nil {
		return 0, err
	}
	var refValue any
	if refJSON != "" {
		refValue = refJSON
	}
	res, err := r.db.ExecContext(ctx,
		`INSERT INTO artifact_versions (artifact_id, run_id, sha256, size, storage_key, storage_ref, summary_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		v.ArtifactID, v.RunID, v.SHA256, v.Size, v.StorageKey, refValue, v.SummaryJSON, v.CreatedAt)
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	v.ID = id
	return id, nil
}

// UpdateVersionSummary refreshes mutable metadata (traffic snapshot, change
// reason) on an existing content-addressed version. The artifact bytes remain
// immutable; only summary_json changes.
func (r *artifactRepo) UpdateVersionSummary(ctx context.Context, versionID int64, summaryJSON string) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE artifact_versions SET summary_json=? WHERE id=?`,
		summaryJSON, versionID)
	return err
}

func (r *artifactRepo) SetCurrent(ctx context.Context, artifactID, versionID int64) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE artifacts SET current_version_id=? WHERE id=?`, versionID, artifactID)
	return err
}

func (r *artifactRepo) queryVersion(ctx context.Context, query string, args ...any) (*ArtifactVersion, error) {
	var v ArtifactVersion
	var rid sql.NullInt64
	var refJSON string
	err := r.db.QueryRowContext(ctx, query, args...).Scan(&v.ID, &v.ArtifactID, &rid, &v.SHA256, &v.Size, &v.StorageKey, &v.SummaryJSON, &v.CreatedAt, &refJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if rid.Valid {
		v.RunID = &rid.Int64
	}
	if err == nil {
		v.StorageRef = parseStorageRefColumn(refJSON)
	}
	return &v, err
}

func scanVersions(rows *sql.Rows) ([]ArtifactVersion, error) {
	var list []ArtifactVersion
	for rows.Next() {
		var v ArtifactVersion
		var rid sql.NullInt64
		var refJSON string
		if err := rows.Scan(&v.ID, &v.ArtifactID, &rid, &v.SHA256, &v.Size, &v.StorageKey, &v.SummaryJSON, &v.CreatedAt, &refJSON); err != nil {
			return nil, err
		}
		if rid.Valid {
			v.RunID = &rid.Int64
		}
		v.StorageRef = parseStorageRefColumn(refJSON)
		list = append(list, v)
	}
	return list, rows.Err()
}

// parseStorageRefColumn tolerates empty or unparsable legacy values: the
// manager then falls back to storage_key/storage_backend. A reference whose
// backend or key shape is not usable is treated the same way.
func parseStorageRefColumn(raw string) *StorageRef {
	ref, err := ParseStorageRef(raw)
	if err != nil {
		return nil
	}
	if ref.Backend != "local" && ref.Backend != "s3" {
		return nil
	}
	if err := validateStorageRefKey(ref.Backend, ref.Key); err != nil {
		return nil
	}
	return ref
}

// ArtifactVersionRecord is an artifact_versions row plus the v0.9 storage
// backend marker. It is used by the migration/verify/switch CLI and by backup
// object inventories without changing the ArtifactVersion type shared by the
// download path.
type ArtifactVersionRecord struct {
	ArtifactVersion
	StorageBackend string
}

// ListArtifactVersionRecords enumerates every version with its storage backend.
// Old rows without a value are reported as "local".
func (s *Store) ListArtifactVersionRecords(ctx context.Context) ([]ArtifactVersionRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, artifact_id, run_id, sha256, size, storage_key, summary_json, created_at,
		        COALESCE(storage_backend, 'local'), COALESCE(storage_ref, '')
		   FROM artifact_versions
		  ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []ArtifactVersionRecord
	for rows.Next() {
		var rec ArtifactVersionRecord
		var rid sql.NullInt64
		var refJSON string
		if err := rows.Scan(&rec.ID, &rec.ArtifactID, &rid, &rec.SHA256, &rec.Size,
			&rec.StorageKey, &rec.SummaryJSON, &rec.CreatedAt, &rec.StorageBackend, &refJSON); err != nil {
			return nil, err
		}
		if rid.Valid {
			rec.RunID = &rid.Int64
		}
		if rec.StorageBackend == "" {
			rec.StorageBackend = "local"
		}
		rec.StorageRef = parseStorageRefColumn(refJSON)
		list = append(list, rec)
	}
	return list, rows.Err()
}

// UpdateVersionLocation writes the backfilled content facts and storage_ref for
// one version inside the caller's transaction.
func (tx *Tx) UpdateVersionLocation(ctx context.Context, versionID int64, sha256 string, size int64, ref *StorageRef) error {
	refJSON, err := ref.Marshal()
	if err != nil {
		return err
	}
	var refValue any
	if refJSON != "" {
		refValue = refJSON
	}
	_, err = tx.db.ExecContext(ctx,
		`UPDATE artifact_versions SET sha256=?, size=?, storage_ref=? WHERE id=?`,
		sha256, size, refValue, versionID)
	return err
}

// UpdateVersionLocation is the non-transactional form of the same operation.
func (s *Store) UpdateVersionLocation(ctx context.Context, versionID int64, sha256 string, size int64, ref *StorageRef) error {
	return s.InTx(ctx, func(tx *Tx) error {
		return tx.UpdateVersionLocation(ctx, versionID, sha256, size, ref)
	})
}

// SetArtifactVersionStorageRef records the authoritative object location while
// leaving storage_key and storage_backend in place for rollback compatibility.
func (tx *Tx) SetArtifactVersionStorageRef(ctx context.Context, versionID int64, ref *StorageRef) error {
	refJSON, err := ref.Marshal()
	if err != nil {
		return err
	}
	var refValue any
	if refJSON != "" {
		refValue = refJSON
	}
	_, err = tx.db.ExecContext(ctx,
		`UPDATE artifact_versions SET storage_ref=? WHERE id=?`, refValue, versionID)
	return err
}

// SetArtifactVersionStorageRef is the non-transactional form used by repair
// paths outside a publish transaction.
func (s *Store) SetArtifactVersionStorageRef(ctx context.Context, versionID int64, ref *StorageRef) error {
	return s.InTx(ctx, func(tx *Tx) error {
		return tx.SetArtifactVersionStorageRef(ctx, versionID, ref)
	})
}

// ArtifactVersionBackend returns the storage backend recorded for one version.
// Rows written before v0.9 read as "local".
func (s *Store) ArtifactVersionBackend(ctx context.Context, versionID int64) (string, error) {
	var backend string
	err := s.db.QueryRowContext(ctx,
		`SELECT COALESCE(storage_backend, 'local') FROM artifact_versions WHERE id=?`, versionID).Scan(&backend)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if backend == "" {
		backend = "local"
	}
	return backend, nil
}

// SetArtifactVersionBackend updates only the storage backend marker for one
// version. Callers use it inside Publish transactions.
func (s *Store) SetArtifactVersionBackend(ctx context.Context, versionID int64, backend string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE artifact_versions SET storage_backend=? WHERE id=?`, backend, versionID)
	return err
}

// SetArtifactVersionBackend is the transaction-scoped variant of the Store
// method with the same name.
func (tx *Tx) SetArtifactVersionBackend(ctx context.Context, versionID int64, backend string) error {
	_, err := tx.db.ExecContext(ctx,
		`UPDATE artifact_versions SET storage_backend=? WHERE id=?`, backend, versionID)
	return err
}

// SetArtifactVersionBackends updates the given versions in one transaction.
// It is used by `artifacts switch --read-only` after the caller has verified
// that the target backend holds each object.
func (s *Store) SetArtifactVersionBackends(ctx context.Context, ids []int64, backend string) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	var updated int64
	err := s.InTx(ctx, func(tx *Tx) error {
		for _, id := range ids {
			res, err := tx.db.ExecContext(ctx,
				`UPDATE artifact_versions SET storage_backend=? WHERE id=?`, backend, id)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			updated += n
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return updated, nil
}

// SwitchArtifactBackends moves every version not already on backend to it in a
// single UPDATE. It is used by `artifacts switch --write`.
func (s *Store) SwitchArtifactBackends(ctx context.Context, backend string) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE artifact_versions SET storage_backend=? WHERE COALESCE(storage_backend, 'local')<>?`,
		backend, backend)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
