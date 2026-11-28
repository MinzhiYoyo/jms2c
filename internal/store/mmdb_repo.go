package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// MMDB version states. At most one row is active; the application maintains
// that invariant because switching needs a short retired/active window.
const (
	MMDBStatusCandidate = "candidate"
	MMDBStatusActive    = "active"
	MMDBStatusRetired   = "retired"
	MMDBStatusRejected  = "rejected"
)

// ErrMMDBStatus reports an operation attempted from an incompatible version
// state, for example activating a retired file or rolling back a candidate.
var ErrMMDBStatus = errors.New("store: MMDB version status conflict")

// MMDBVersion is one row of geo_mmdb_versions. Filename is a basename inside
// data/geo and never contains a path. ActivatedAt/By are nil until the version
// has been active at least once.
type MMDBVersion struct {
	Filename        string
	DatabaseType    string
	BuildEpoch      int64
	IPVersion       int
	SizeBytes       int64
	SHA256          string
	Status          string
	ValidationError string
	ActivatedAt     *int64
	ActivatedBy     *int64
	CreatedAt       int64
}

// MMDBRepo persists candidate, active and retired MMDB versions. It lives in
// its own file so v0.6 store interfaces stay unchanged.
type MMDBRepo interface {
	UpsertMMDBVersion(ctx context.Context, version *MMDBVersion) error
	GetMMDBVersion(ctx context.Context, filename string) (*MMDBVersion, error)
	ListMMDBVersions(ctx context.Context, status string) ([]MMDBVersion, error)
	ActiveMMDBVersion(ctx context.Context) (*MMDBVersion, error)
	SetMMDBStatus(ctx context.Context, filename, status, validationError string, activatedAt, activatedBy *int64) error
	// ActivateMMDBVersion marks filename active, retires the previous active
	// row and prunes retired rows beyond keepRetired in one transaction.
	ActivateMMDBVersion(ctx context.Context, filename string, now int64, activatedBy *int64, keepRetired int) error
	// RollbackMMDBVersion activates a retired row and retires the current one.
	RollbackMMDBVersion(ctx context.Context, filename string, now int64, activatedBy *int64) error
}

// MMDB returns the MMDB version repository. The method lives here so store.go
// does not change.
func (s *Store) MMDB() MMDBRepo { return &mmdbRepo{s.db} }

// MMDB returns the MMDB version repository bound to the caller's transaction.
func (tx *Tx) MMDB() MMDBRepo { return &mmdbRepo{tx.db} }

type mmdbRepo struct{ db execer }

var _ MMDBRepo = (*mmdbRepo)(nil)

const mmdbVersionColumns = `filename, database_type, build_epoch, ip_version,
	size_bytes, sha256, status, validation_error, activated_at, activated_by, created_at`

func (r *mmdbRepo) UpsertMMDBVersion(ctx context.Context, version *MMDBVersion) error {
	if version == nil {
		return errors.New("store: MMDB version is nil")
	}
	version.Filename = strings.TrimSpace(version.Filename)
	if version.Filename == "" {
		return errors.New("store: MMDB version needs a filename")
	}
	if version.Status == "" {
		version.Status = MMDBStatusCandidate
	}
	switch version.Status {
	case MMDBStatusCandidate, MMDBStatusActive, MMDBStatusRetired, MMDBStatusRejected:
	default:
		return fmt.Errorf("store: invalid MMDB status %q", version.Status)
	}
	if version.CreatedAt <= 0 {
		version.CreatedAt = unixNow()
	}
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO geo_mmdb_versions
		 (filename, database_type, build_epoch, ip_version, size_bytes, sha256,
		  status, validation_error, activated_at, activated_by, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(filename) DO UPDATE SET
		   database_type=excluded.database_type,
		   build_epoch=excluded.build_epoch,
		   ip_version=excluded.ip_version,
		   size_bytes=excluded.size_bytes,
		   sha256=excluded.sha256,
		   status=CASE WHEN geo_mmdb_versions.status='active' THEN 'active'
		               ELSE excluded.status END,
		   validation_error=CASE WHEN geo_mmdb_versions.status='active' THEN ''
		                         ELSE excluded.validation_error END,
		   activated_at=CASE WHEN geo_mmdb_versions.status='active'
		                     THEN geo_mmdb_versions.activated_at
		                     ELSE excluded.activated_at END,
		   activated_by=CASE WHEN geo_mmdb_versions.status='active'
		                     THEN geo_mmdb_versions.activated_by
		                     ELSE excluded.activated_by END`,
		version.Filename, version.DatabaseType, version.BuildEpoch, version.IPVersion,
		version.SizeBytes, version.SHA256, version.Status, version.ValidationError,
		geoNullIntPtr(version.ActivatedAt), geoNullIntPtr(version.ActivatedBy), version.CreatedAt)
	return err
}

func (r *mmdbRepo) GetMMDBVersion(ctx context.Context, filename string) (*MMDBVersion, error) {
	rows, err := queryMMDBVersions(ctx, r.db,
		`SELECT `+mmdbVersionColumns+` FROM geo_mmdb_versions WHERE filename=?`,
		strings.TrimSpace(filename))
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, ErrNotFound
	}
	return &rows[0], nil
}

func (r *mmdbRepo) ListMMDBVersions(ctx context.Context, status string) ([]MMDBVersion, error) {
	status = strings.TrimSpace(status)
	query := `SELECT ` + mmdbVersionColumns + ` FROM geo_mmdb_versions`
	var args []any
	if status != "" {
		query += ` WHERE status=?`
		args = append(args, status)
	}
	query += ` ORDER BY CASE status
	                     WHEN 'active' THEN 0
	                     WHEN 'candidate' THEN 1
	                     WHEN 'retired' THEN 2
	                     ELSE 3 END,
	                  COALESCE(activated_at, created_at) DESC, filename`
	return queryMMDBVersions(ctx, r.db, query, args...)
}

func (r *mmdbRepo) ActiveMMDBVersion(ctx context.Context) (*MMDBVersion, error) {
	rows, err := queryMMDBVersions(ctx, r.db,
		`SELECT `+mmdbVersionColumns+` FROM geo_mmdb_versions
		 WHERE status='active' ORDER BY activated_at DESC LIMIT 1`)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, ErrNotFound
	}
	return &rows[0], nil
}

func (r *mmdbRepo) SetMMDBStatus(ctx context.Context, filename, status, validationError string, activatedAt, activatedBy *int64) error {
	filename = strings.TrimSpace(filename)
	if filename == "" {
		return errors.New("store: MMDB version needs a filename")
	}
	switch status {
	case MMDBStatusCandidate, MMDBStatusActive, MMDBStatusRetired, MMDBStatusRejected:
	default:
		return fmt.Errorf("store: invalid MMDB status %q", status)
	}
	result, err := r.db.ExecContext(ctx,
		`UPDATE geo_mmdb_versions
		 SET status=?, validation_error=?, activated_at=?, activated_by=?
		 WHERE filename=?`,
		status, validationError, geoNullIntPtr(activatedAt), geoNullIntPtr(activatedBy), filename)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *mmdbRepo) ActivateMMDBVersion(ctx context.Context, filename string, now int64, activatedBy *int64, keepRetired int) error {
	filename = strings.TrimSpace(filename)
	if filename == "" {
		return errors.New("store: MMDB version needs a filename")
	}
	if now <= 0 {
		now = unixNow()
	}
	if keepRetired < 0 {
		keepRetired = 0
	}
	return r.withTx(ctx, func(db execer) error {
		var status string
		err := db.QueryRowContext(ctx,
			`SELECT status FROM geo_mmdb_versions WHERE filename=?`, filename).Scan(&status)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if status != MMDBStatusCandidate {
			return fmt.Errorf("%w: %s is %s, want candidate", ErrMMDBStatus, filename, status)
		}
		if _, err := db.ExecContext(ctx,
			`UPDATE geo_mmdb_versions SET status='retired'
			 WHERE status='active' AND filename<>?`, filename); err != nil {
			return fmt.Errorf("store: retire active MMDB: %w", err)
		}
		if _, err := db.ExecContext(ctx,
			`UPDATE geo_mmdb_versions
			 SET status='active', validation_error='', activated_at=?, activated_by=?
			 WHERE filename=?`,
			now, geoNullIntPtr(activatedBy), filename); err != nil {
			return fmt.Errorf("store: activate MMDB: %w", err)
		}
		// Keep the most recently activated retired versions. Older rows are
		// removed from the table; their files are left for manual cleanup.
		if _, err := db.ExecContext(ctx,
			`DELETE FROM geo_mmdb_versions
			 WHERE status='retired' AND filename NOT IN (
			   SELECT filename FROM geo_mmdb_versions
			   WHERE status='retired'
			   ORDER BY COALESCE(activated_at, created_at) DESC, filename DESC
			   LIMIT ?
			 )`, keepRetired); err != nil {
			return fmt.Errorf("store: prune retired MMDB rows: %w", err)
		}
		return nil
	})
}

func (r *mmdbRepo) RollbackMMDBVersion(ctx context.Context, filename string, now int64, activatedBy *int64) error {
	filename = strings.TrimSpace(filename)
	if filename == "" {
		return errors.New("store: MMDB version needs a filename")
	}
	if now <= 0 {
		now = unixNow()
	}
	return r.withTx(ctx, func(db execer) error {
		var status string
		err := db.QueryRowContext(ctx,
			`SELECT status FROM geo_mmdb_versions WHERE filename=?`, filename).Scan(&status)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if status != MMDBStatusRetired {
			return fmt.Errorf("%w: %s is %s, want retired", ErrMMDBStatus, filename, status)
		}
		if _, err := db.ExecContext(ctx,
			`UPDATE geo_mmdb_versions SET status='retired'
			 WHERE status='active' AND filename<>?`, filename); err != nil {
			return fmt.Errorf("store: retire current MMDB: %w", err)
		}
		if _, err := db.ExecContext(ctx,
			`UPDATE geo_mmdb_versions
			 SET status='active', activated_at=?, activated_by=?
			 WHERE filename=?`,
			now, geoNullIntPtr(activatedBy), filename); err != nil {
			return fmt.Errorf("store: rollback MMDB: %w", err)
		}
		return nil
	})
}

func (r *mmdbRepo) withTx(ctx context.Context, fn func(execer) error) error {
	switch db := r.db.(type) {
	case *sql.DB:
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if err := fn(tx); err != nil {
			_ = tx.Rollback()
			return err
		}
		return tx.Commit()
	case *sql.Tx:
		return fn(db)
	default:
		return fn(r.db)
	}
}

func queryMMDBVersions(ctx context.Context, db execer, query string, args ...any) ([]MMDBVersion, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MMDBVersion
	for rows.Next() {
		var version MMDBVersion
		var activatedAt, activatedBy sql.NullInt64
		if err := rows.Scan(
			&version.Filename, &version.DatabaseType, &version.BuildEpoch,
			&version.IPVersion, &version.SizeBytes, &version.SHA256,
			&version.Status, &version.ValidationError, &activatedAt, &activatedBy,
			&version.CreatedAt); err != nil {
			return nil, err
		}
		if activatedAt.Valid {
			value := activatedAt.Int64
			version.ActivatedAt = &value
		}
		if activatedBy.Valid {
			value := activatedBy.Int64
			version.ActivatedBy = &value
		}
		out = append(out, version)
	}
	return out, rows.Err()
}
