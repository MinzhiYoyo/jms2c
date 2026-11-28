package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

const (
	JobNodeStatusAvailable   = "available"
	JobNodeStatusUnavailable = "unavailable"
	JobNodeStatusRemoved     = "removed"
	JobNodeStatusDisabled    = "disabled"
)

// JobNode is one row of the current node inventory. It intentionally includes
// the high-sensitivity raw_line/raw_json and port columns so the job writer can
// persist and re-parse upstream content. Web code must use JobNodeView through
// ListSafe/ListSafeByJob instead of this type.
type JobNode struct {
	ID           int64
	JobName      string
	ArtifactSlug string
	NodeKey      string
	Name         string
	OriginalName string
	Type         string
	Server       string
	Port         int
	Network      string
	TLS          bool

	RawLine string
	RawJSON string

	// CredentialFingerprint is a truncated SHA-256 over credential material and
	// never contains the password/UUID itself. CredentialComplete reports
	// whether type/server/port and the protocol credential are present.
	CredentialFingerprint string
	CredentialComplete    bool

	ResolvedIP    string
	CountryCode   string
	CountrySource string
	MultiLocation bool
	DBBuild       int64
	Seq           int

	Status        string
	FirstSeen     int64
	LastSeen      int64
	LastRunID     int64
	LastVersionID int64
	RemovedAt     int64
}

// JobNodeView is the display-safe node view. It deliberately has no port,
// raw_line, raw_json or credential columns, so templates cannot accidentally
type JobNodeView struct {
	ID           int64
	JobName      string
	ArtifactSlug string
	NodeKey      string
	Name         string
	OriginalName string
	Type         string
	Server       string
	Network      string
	TLS          bool

	ResolvedIP    string
	CountryCode   string
	CountrySource string
	MultiLocation bool
	DBBuild       int64
	Seq           int

	Status    string
	FirstSeen int64
	LastSeen  int64
}

// DisplayName returns the current display name with safe fallbacks.
func (v JobNodeView) DisplayName() string {
	switch {
	case strings.TrimSpace(v.Name) != "":
		return v.Name
	case strings.TrimSpace(v.OriginalName) != "":
		return v.OriginalName
	default:
		return v.NodeKey
	}
}

// ShowOriginalName reports whether the view should render the upstream name on
// a second line.
func (v JobNodeView) ShowOriginalName() bool {
	original := strings.TrimSpace(v.OriginalName)
	return original != "" && original != strings.TrimSpace(v.DisplayName())
}

// IsActive reports whether the node is in the current inventory.
func (v JobNodeView) IsActive() bool { return v.Status != JobNodeStatusRemoved }

// StatusLabel is the page wording for the status column. It describes upstream
// availability and parse completeness, not network reachability.
func (v JobNodeView) StatusLabel() string {
	switch v.Status {
	case JobNodeStatusAvailable:
		return "可用"
	case JobNodeStatusUnavailable:
		return "不可用"
	case JobNodeStatusRemoved:
		return "已移除"
	case JobNodeStatusDisabled:
		return "已停用"
	default:
		return v.Status
	}
}

// JobNodeFilter selects the display-safe inventory. JobNames and ArtifactSlugs
// are OR groups: an empty slice means no restriction. IncludeRemoved defaults to
// false because removed nodes are hidden on overview pages.
type JobNodeFilter struct {
	JobNames       []string
	ArtifactSlugs  []string
	IncludeRemoved bool
	Limit          int
	Offset         int
}

// JobNodeSnapshot is one successful run's complete inventory. An empty Nodes
// slice is a no-op: it never marks the previous snapshot as removed.
type JobNodeSnapshot struct {
	JobName      string
	ArtifactSlug string
	RunID        int64
	VersionID    int64
	CapturedAt   int64
	Nodes        []JobNode
}

// JobNodeSnapshotResult reports how many rows were written. DuplicateKeys lists
// node keys that appeared more than once in the snapshot; only the first row was
// kept.
type JobNodeSnapshotResult struct {
	Upserted      int
	Removed       int
	DuplicateKeys []string
}

// JobNodeRepo is the current node read/write model. UpsertSnapshot is the only
// writer in v0.7; ListSafe and ListSafeByJob never select sensitive columns.
type JobNodeRepo interface {
	UpsertSnapshot(ctx context.Context, snapshot JobNodeSnapshot) (JobNodeSnapshotResult, error)
	ListSafe(ctx context.Context, filter JobNodeFilter) ([]JobNodeView, error)
	ListSafeByJob(ctx context.Context, jobName string, includeRemoved bool, limit int) ([]JobNodeView, error)
	CountByStatus(ctx context.Context, jobName string) (map[string]int, error)
	CleanupRemovedBefore(ctx context.Context, before int64) (int64, error)
}

// JobNodes returns the node inventory repository. It is defined here so the
// stable Store/Tx method blocks in store.go stay untouched.
func (s *Store) JobNodes() JobNodeRepo { return &jobNodeRepo{s.db} }

// JobNodes returns the node inventory repository bound to the caller's
// transaction. UpsertSnapshot detects the transaction and uses it directly.
func (tx *Tx) JobNodes() JobNodeRepo { return &jobNodeRepo{tx.db} }

type jobNodeRepo struct{ db execer }

var _ JobNodeRepo = (*jobNodeRepo)(nil)

const jobNodeSafeColumns = `id, job_name, artifact_slug, node_key, name, original_name,
	type, server, network, tls, resolved_ip, country_code, country_source,
	multi_location, db_build, seq, status, first_seen, last_seen`

const jobNodeUpsertSQL = `
INSERT INTO job_nodes (
	job_name, artifact_slug, node_key, name, original_name, type, server, port,
	network, tls, raw_line, raw_json, credential_fingerprint, credential_complete,
	resolved_ip, country_code, country_source, multi_location, db_build, seq,
	status, first_seen, last_seen, last_run_id, last_version_id, removed_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
ON CONFLICT(job_name, node_key) DO UPDATE SET
	artifact_slug = excluded.artifact_slug,
	name = excluded.name,
	original_name = excluded.original_name,
	type = excluded.type,
	server = excluded.server,
	port = excluded.port,
	network = excluded.network,
	tls = excluded.tls,
	raw_line = excluded.raw_line,
	raw_json = excluded.raw_json,
	credential_fingerprint = excluded.credential_fingerprint,
	credential_complete = excluded.credential_complete,
	resolved_ip = excluded.resolved_ip,
	country_code = excluded.country_code,
	country_source = excluded.country_source,
	multi_location = excluded.multi_location,
	db_build = excluded.db_build,
	seq = excluded.seq,
	status = excluded.status,
	last_seen = excluded.last_seen,
	last_run_id = excluded.last_run_id,
	last_version_id = excluded.last_version_id,
	removed_at = 0`

// UpsertSnapshot writes one successful run's inventory in a single
// transaction. All currently active rows for the job are marked removed first,
// then every supplied node is upserted back to available/unavailable. The
// first_seen value of existing rows is preserved. An empty snapshot is a no-op.
func (r *jobNodeRepo) UpsertSnapshot(ctx context.Context, snapshot JobNodeSnapshot) (JobNodeSnapshotResult, error) {
	var result JobNodeSnapshotResult
	jobName := strings.TrimSpace(snapshot.JobName)
	if jobName == "" {
		return result, fmt.Errorf("store: job node snapshot needs a job name")
	}
	if len(snapshot.Nodes) == 0 {
		return result, nil
	}
	capturedAt := snapshot.CapturedAt
	if capturedAt <= 0 {
		capturedAt = unixNow()
	}

	seen := make(map[string]struct{}, len(snapshot.Nodes))
	nodes := make([]JobNode, 0, len(snapshot.Nodes))
	for _, node := range snapshot.Nodes {
		key := strings.TrimSpace(node.NodeKey)
		if key == "" {
			result.DuplicateKeys = append(result.DuplicateKeys, key)
			continue
		}
		if _, ok := seen[key]; ok {
			result.DuplicateKeys = append(result.DuplicateKeys, key)
			continue
		}
		seen[key] = struct{}{}
		node.JobName = jobName
		node.ArtifactSlug = snapshot.ArtifactSlug
		node.NodeKey = key
		nodes = append(nodes, node)
	}
	if len(nodes) == 0 {
		return result, nil
	}

	err := r.withTx(ctx, func(db execer) error {
		if _, err := db.ExecContext(ctx,
			`UPDATE job_nodes
			    SET status = ?, removed_at = ?
			  WHERE job_name = ? AND status IN (?, ?)`,
			JobNodeStatusRemoved, capturedAt, jobName,
			JobNodeStatusAvailable, JobNodeStatusUnavailable); err != nil {
			return fmt.Errorf("store: mark removed job nodes: %w", err)
		}

		var stmt *sql.Stmt
		if preparer, ok := db.(interface {
			PrepareContext(context.Context, string) (*sql.Stmt, error)
		}); ok {
			prepared, err := preparer.PrepareContext(ctx, jobNodeUpsertSQL)
			if err != nil {
				return fmt.Errorf("store: prepare job node upsert: %w", err)
			}
			stmt = prepared
			defer stmt.Close()
		}

		for _, node := range nodes {
			status := normalizeJobNodeStatus(node.Status, node.CredentialComplete)
			firstSeen := node.FirstSeen
			if firstSeen <= 0 {
				firstSeen = capturedAt
			}
			args := []any{
				jobName, snapshot.ArtifactSlug, node.NodeKey, node.Name, node.OriginalName,
				node.Type, node.Server, node.Port, node.Network, boolInt(node.TLS),
				node.RawLine, node.RawJSON, node.CredentialFingerprint, boolInt(node.CredentialComplete),
				node.ResolvedIP, node.CountryCode, node.CountrySource, boolInt(node.MultiLocation),
				node.DBBuild, node.Seq, status, firstSeen, capturedAt,
				snapshot.RunID, snapshot.VersionID,
			}
			var execErr error
			if stmt != nil {
				_, execErr = stmt.ExecContext(ctx, args...)
			} else {
				_, execErr = db.ExecContext(ctx, jobNodeUpsertSQL, args...)
			}
			if execErr != nil {
				return fmt.Errorf("store: upsert job node %s: %w", node.NodeKey, execErr)
			}
			result.Upserted++
		}

		row := db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM job_nodes
			  WHERE job_name = ? AND status = ? AND removed_at = ?`,
			jobName, JobNodeStatusRemoved, capturedAt)
		if err := row.Scan(&result.Removed); err != nil {
			return fmt.Errorf("store: count removed job nodes: %w", err)
		}
		return nil
	})
	if err != nil {
		return JobNodeSnapshotResult{}, err
	}
	return result, nil
}

// withTx reuses the caller's transaction when the repository was obtained from
// Tx, and starts a local transaction for Store-level calls. The store uses one
// connection, so opening a nested transaction would deadlock.
func (r *jobNodeRepo) withTx(ctx context.Context, fn func(execer) error) error {
	switch db := r.db.(type) {
	case *sql.Tx:
		return fn(db)
	case *sql.DB:
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if err := fn(tx); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("store: commit job node snapshot: %w", err)
		}
		return nil
	default:
		return fn(r.db)
	}
}

func normalizeJobNodeStatus(status string, complete bool) string {
	status = strings.TrimSpace(status)
	if status == JobNodeStatusAvailable || status == JobNodeStatusUnavailable {
		return status
	}
	if complete {
		return JobNodeStatusAvailable
	}
	return JobNodeStatusUnavailable
}

// ListSafeByJob is the convenience query for one job overview. An empty job
// name returns no rows instead of every job.
func (r *jobNodeRepo) ListSafeByJob(ctx context.Context, jobName string, includeRemoved bool, limit int) ([]JobNodeView, error) {
	if strings.TrimSpace(jobName) == "" {
		return nil, nil
	}
	return r.ListSafe(ctx, JobNodeFilter{
		JobNames:       []string{jobName},
		IncludeRemoved: includeRemoved,
		Limit:          limit,
	})
}

// ListSafe returns display-safe rows only. It never selects port, raw_line,
// raw_json, credential_fingerprint or credential_complete.
func (r *jobNodeRepo) ListSafe(ctx context.Context, filter JobNodeFilter) ([]JobNodeView, error) {
	query := strings.Builder{}
	query.WriteString(`SELECT ` + jobNodeSafeColumns + ` FROM job_nodes WHERE 1=1`)
	args := make([]any, 0, len(filter.JobNames)+3)

	if jobs := cleanNodeFilterValues(filter.JobNames); len(jobs) > 0 {
		query.WriteString(` AND job_name IN (` + placeholders(len(jobs)) + `)`)
		for _, job := range jobs {
			args = append(args, job)
		}
	}
	if slugs := cleanNodeFilterValues(filter.ArtifactSlugs); len(slugs) > 0 {
		query.WriteString(` AND artifact_slug IN (` + placeholders(len(slugs)) + `)`)
		for _, slug := range slugs {
			args = append(args, slug)
		}
	}
	if !filter.IncludeRemoved {
		query.WriteString(` AND status <> ?`)
		args = append(args, JobNodeStatusRemoved)
	}
	query.WriteString(` ORDER BY CASE status
			WHEN ? THEN 0 WHEN ? THEN 1 WHEN ? THEN 2 ELSE 3 END,
		country_code, seq, name COLLATE NOCASE, node_key`)
	args = append(args,
		JobNodeStatusAvailable, JobNodeStatusUnavailable, JobNodeStatusDisabled)

	limit := filter.Limit
	if limit <= 0 {
		limit = 200
	}
	if limit > 2000 {
		limit = 2000
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	query.WriteString(` LIMIT ? OFFSET ?`)
	args = append(args, limit, offset)

	rows, err := r.db.QueryContext(ctx, query.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]JobNodeView, 0, limit)
	for rows.Next() {
		var view JobNodeView
		var tls, multi int
		if err := rows.Scan(
			&view.ID, &view.JobName, &view.ArtifactSlug, &view.NodeKey,
			&view.Name, &view.OriginalName, &view.Type, &view.Server,
			&view.Network, &tls, &view.ResolvedIP, &view.CountryCode,
			&view.CountrySource, &multi, &view.DBBuild, &view.Seq,
			&view.Status, &view.FirstSeen, &view.LastSeen,
		); err != nil {
			return nil, err
		}
		view.TLS = tls != 0
		view.MultiLocation = multi != 0
		out = append(out, view)
	}
	return out, rows.Err()
}

// CountByStatus returns counts for every status. An empty jobName counts all
// jobs; missing statuses are present with zero so templates do not need a
// lookup guard.
func (r *jobNodeRepo) CountByStatus(ctx context.Context, jobName string) (map[string]int, error) {
	out := map[string]int{
		JobNodeStatusAvailable:   0,
		JobNodeStatusUnavailable: 0,
		JobNodeStatusRemoved:     0,
		JobNodeStatusDisabled:    0,
	}
	query := `SELECT status, COUNT(*) FROM job_nodes`
	args := []any{}
	if jobName = strings.TrimSpace(jobName); jobName != "" {
		query += ` WHERE job_name = ?`
		args = append(args, jobName)
	}
	query += ` GROUP BY status`
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var status string
		var count int
		if err := rows.Scan(&status, &count); err != nil {
			return nil, err
		}
		out[status] = count
	}
	return out, rows.Err()
}

// CleanupRemovedBefore deletes removed rows whose removed_at is older than the
// cutoff. Active and unavailable rows are never touched. Rows with removed_at=0
// (defensive legacy case) fall back to last_seen.
func (r *jobNodeRepo) CleanupRemovedBefore(ctx context.Context, before int64) (int64, error) {
	if before <= 0 {
		return 0, nil
	}
	res, err := r.db.ExecContext(ctx,
		`DELETE FROM job_nodes
		  WHERE status = ?
		    AND ((removed_at > 0 AND removed_at < ?)
		         OR (removed_at = 0 AND last_seen < ?))`,
		JobNodeStatusRemoved, before, before)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func cleanNodeFilterValues(values []string) []string {
	out := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

func placeholders(n int) string {
	if n <= 0 {
		return ""
	}
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}
