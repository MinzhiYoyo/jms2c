package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// BackupTo writes a consistent SQLite snapshot of dbPath to dest. The snapshot
// is taken from a temporary copy whose sessions and login_locks tables are
// empty, so a restored archive never carries live sessions or lockouts. It does
// not run migrations or open the application store.
func BackupTo(ctx context.Context, dbPath, dest string) error {
	if sameFilePath(dbPath, dest) {
		return fmt.Errorf("backup: destination %s must not overwrite the source database %s", dest, dbPath)
	}
	if _, err := os.Stat(dbPath); err != nil {
		return fmt.Errorf("stat database: %w", err)
	}
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create backup directory: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".jms2c-snapshot-*.db")
	if err != nil {
		return fmt.Errorf("create snapshot temp: %w", err)
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	if err := os.Remove(tmpPath); err != nil {
		return fmt.Errorf("prepare snapshot temp: %w", err)
	}
	defer func() {
		_ = os.Remove(tmpPath)
		_ = os.Remove(tmpPath + "-wal")
		_ = os.Remove(tmpPath + "-shm")
	}()

	if err := vacuumInto(ctx, dbPath, tmpPath); err != nil {
		return err
	}
	if err := clearTransientBackupTables(ctx, tmpPath); err != nil {
		return err
	}
	if err := os.Remove(dest); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove old snapshot: %w", err)
	}
	if err := vacuumInto(ctx, tmpPath, dest); err != nil {
		return err
	}
	if err := os.Chmod(dest, 0o600); err != nil {
		return fmt.Errorf("chmod snapshot: %w", err)
	}
	return nil
}

func vacuumInto(ctx context.Context, source, dest string) error {
	if _, err := os.Stat(source); err != nil {
		return fmt.Errorf("stat database: %w", err)
	}
	db, err := sql.Open("sqlite", source+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, dest); err != nil {
		return fmt.Errorf("vacuum into: %w", err)
	}
	return nil
}

// clearTransientBackupTables empties the two state tables that must never leave
// login_locks yet; a missing table is not an error.
func clearTransientBackupTables(ctx context.Context, dbPath string) error {
	db, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return fmt.Errorf("open snapshot for cleanup: %w", err)
	}
	defer func() { _ = db.Close() }()
	for _, table := range []string{"sessions", "login_locks"} {
		if _, err := db.ExecContext(ctx, `DELETE FROM `+table); err != nil {
			if strings.Contains(err.Error(), "no such table") {
				continue
			}
			return fmt.Errorf("clear %s in snapshot: %w", table, err)
		}
	}
	return nil
}

// RetentionCutoffs selects one daily retention pass. A zero dated cutoff
// disables that deletion; Now is required for rate-limit and lock cleanup.
type RetentionCutoffs struct {
	RunsBefore         int64
	AuditLogsBefore    int64
	NodesRemovedBefore int64
	GeoInactiveBefore  int64
	SentEmailsBefore   int64
	Now                int64
	LoginLockBefore    int64
}

// RetentionCounts reports the rows removed by one retention pass.
type RetentionCounts struct {
	Runs             int64
	AuditLogs        int64
	JobNodes         int64
	GeoAssignments   int64
	SentEmails       int64
	RateLimitBuckets int64
	LoginLocks       int64
}

// CleanupRetention deletes expired operational rows. It is intentionally
// separate from audit/retention reporting: callers only log the counts.
func (s *Store) CleanupRetention(ctx context.Context, cutoffs RetentionCutoffs) (RetentionCounts, error) {
	var counts RetentionCounts
	var errs []error
	deleteRows := func(label, query string, args ...any) int64 {
		res, err := s.db.ExecContext(ctx, query, args...)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", label, err))
			return 0
		}
		n, err := res.RowsAffected()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s rows affected: %w", label, err))
			return 0
		}
		return n
	}

	if cutoffs.RunsBefore > 0 {
		counts.Runs = deleteRows("runs", `DELETE FROM runs WHERE created_at < ?`, cutoffs.RunsBefore)
	}
	if cutoffs.AuditLogsBefore > 0 {
		counts.AuditLogs = deleteRows("audit logs", `DELETE FROM audit_logs WHERE created_at < ?`, cutoffs.AuditLogsBefore)
	}
	if cutoffs.NodesRemovedBefore > 0 {
		counts.JobNodes = deleteRows("job nodes",
			`DELETE FROM job_nodes WHERE status='removed' AND last_seen < ?`, cutoffs.NodesRemovedBefore)
	}
	if cutoffs.GeoInactiveBefore > 0 {
		counts.GeoAssignments = deleteRows("geo assignments",
			`DELETE FROM geo_assignments WHERE active=0 AND last_seen < ?`, cutoffs.GeoInactiveBefore)
	}
	if cutoffs.SentEmailsBefore > 0 {
		counts.SentEmails = deleteRows("sent emails",
			`DELETE FROM email_outbox WHERE status='sent' AND COALESCE(sent_at, created_at) < ?`, cutoffs.SentEmailsBefore)
	}
	if cutoffs.Now > 0 {
		counts.RateLimitBuckets = deleteRows("rate limit buckets",
			`DELETE FROM rate_limit_buckets WHERE expires_at <= ?`, cutoffs.Now)
	}
	if cutoffs.LoginLockBefore > 0 && cutoffs.Now > 0 {
		counts.LoginLocks = deleteRows("login locks",
			`DELETE FROM login_locks WHERE updated_at < ? AND (locked_until IS NULL OR locked_until <= ?)`,
			cutoffs.LoginLockBefore, cutoffs.Now)
	}
	return counts, errors.Join(errs...)
}

var auditDetailNamePattern = regexp.MustCompile(`audit-details/([0-9a-f]{64})`)

// AuditDetailObjectNames returns the basenames of audit-detail objects still
// referenced by audit rows. The R3 detail_ref column is used when present; on
// databases that only have detail_json the JSON text is scanned for
// audit-details/<sha256> references. This lets maintenance delete only objects
// that no row mentions.
func (s *Store) AuditDetailObjectNames(ctx context.Context) (map[string]struct{}, error) {
	hasDetailRef, err := s.columnExists(ctx, "audit_logs", "detail_ref")
	if err != nil {
		return nil, err
	}
	query := `SELECT '', COALESCE(detail_json,'') FROM audit_logs WHERE detail_json LIKE '%audit-details/%'`
	if hasDetailRef {
		query = `SELECT COALESCE(detail_ref,''), COALESCE(detail_json,'') FROM audit_logs
		          WHERE (detail_ref IS NOT NULL AND detail_ref <> '')
		             OR detail_json LIKE '%audit-details/%'`
	}
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list audit detail refs: %w", err)
	}
	defer rows.Close()

	names := make(map[string]struct{})
	for rows.Next() {
		var refValue, detailJSON string
		if err := rows.Scan(&refValue, &detailJSON); err != nil {
			return nil, err
		}
		if refValue != "" {
			if ref, parseErr := ParseStorageRef(refValue); parseErr == nil {
				if class, name := splitStorageKey(ref.Key); class == "audit-details" {
					names[name] = struct{}{}
				}
			}
		}
		for _, match := range auditDetailNamePattern.FindAllStringSubmatch(detailJSON, -1) {
			names[match[1]] = struct{}{}
		}
	}
	return names, rows.Err()
}

func (s *Store) columnExists(ctx context.Context, table, column string) (bool, error) {
	rows, err := s.db.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return false, fmt.Errorf("inspect %s: %w", table, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			cid       int
			name      string
			columnTyp string
			notNull   int
			defaultV  sql.NullString
			pk        int
		)
		if err := rows.Scan(&cid, &name, &columnTyp, &notNull, &defaultV, &pk); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

// sameFilePath reports whether a and b refer to the same file. It compares
// cleaned absolute paths and, when both exist, falls back to os.SameFile.
func sameFilePath(a, b string) bool {
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	if errA == nil && errB == nil && filepath.Clean(absA) == filepath.Clean(absB) {
		return true
	}
	infoA, errA := os.Stat(a)
	infoB, errB := os.Stat(b)
	if errA != nil || errB != nil {
		return false
	}
	return os.SameFile(infoA, infoB)
}
