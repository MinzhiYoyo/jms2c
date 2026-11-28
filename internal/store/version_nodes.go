package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// NodeNamesSummary is the JSON document stored in
// Count is the real node count even when Names is truncated.
type NodeNamesSummary struct {
	Format    int      `json:"format"`
	Count     int      `json:"count"`
	Truncated bool     `json:"truncated"`
	Names     []string `json:"names"`
}

// VersionNodeState is the node part of one artifact_versions row.
type VersionNodeState struct {
	VersionID   int64
	NodeCount   int
	Summary     *NodeNamesSummary
	NodeAdded   int
	NodeRemoved int
}

// VersionNodesRepo stores and reads the per-version node name summary. It is
// deliberately separate from ArtifactRepo so the artifact package and the
// download path keep their existing types.
type VersionNodesRepo interface {
	Get(ctx context.Context, versionID int64) (*VersionNodeState, error)
	Set(ctx context.Context, versionID int64, summary *NodeNamesSummary, nodeCount, nodeAdded, nodeRemoved int) error
}

type versionNodesRepo struct{ db execer }

// VersionNodes returns the version node-summary repository.
func (s *Store) VersionNodes() VersionNodesRepo { return &versionNodesRepo{s.db} }

// VersionNodes returns the repository bound to the transaction.
func (tx *Tx) VersionNodes() VersionNodesRepo { return &versionNodesRepo{tx.db} }

func (r *versionNodesRepo) Get(ctx context.Context, versionID int64) (*VersionNodeState, error) {
	var (
		state VersionNodeState
		raw   sql.NullString
	)
	err := r.db.QueryRowContext(ctx,
		`SELECT id, node_count, node_names_json, node_added, node_removed
		   FROM artifact_versions WHERE id=?`, versionID).
		Scan(&state.VersionID, &state.NodeCount, &raw, &state.NodeAdded, &state.NodeRemoved)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if raw.Valid && strings.TrimSpace(raw.String) != "" {
		var summary NodeNamesSummary
		if json.Unmarshal([]byte(raw.String), &summary) == nil {
			if summary.Names == nil {
				summary.Names = []string{}
			}
			state.Summary = &summary
		}
	}
	return &state, nil
}

func (r *versionNodesRepo) Set(ctx context.Context, versionID int64, summary *NodeNamesSummary, nodeCount, nodeAdded, nodeRemoved int) error {
	var raw any
	if summary != nil {
		encoded, err := json.Marshal(summary)
		if err != nil {
			return err
		}
		raw = string(encoded)
		nodeCount = summary.Count
	}
	_, err := r.db.ExecContext(ctx,
		`UPDATE artifact_versions
		    SET node_count=?, node_names_json=?, node_added=?, node_removed=?
		  WHERE id=?`,
		nodeCount, raw, nodeAdded, nodeRemoved, versionID)
	return err
}

// DigestCandidate is one user eligible for the weekly digest. Only the fields
// needed to render the link status are selected; notification switches added in
// migration 0015 stay out of the shared User type.
type DigestCandidate struct {
	ID            int64
	Email         string
	Name          string
	Role          string
	UserEnabled   bool
	AdminBlocked  bool
	LinkExpiresAt *int64
}

// DigestDownloadStat is one user's served-download aggregate for the window.
type DigestDownloadStat struct {
	Count int64
	Bytes int64
}

// DigestRecentVersion is the newest version of one artifact created inside the
// digest window.
type DigestRecentVersion struct {
	ArtifactID int64
	Slug       string
	VersionID  int64
	SHA256     string
	CreatedAt  int64
}

// DigestCandidates lists active users who opted into the weekly digest.
func (s *Store) DigestCandidates(ctx context.Context) ([]DigestCandidate, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, email, name, role, user_enabled, admin_blocked, link_expires_at
		   FROM users
		  WHERE status='active' AND deleted_at IS NULL AND notify_weekly_digest=1
		  ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []DigestCandidate
	for rows.Next() {
		var (
			c       DigestCandidate
			enabled int
			blocked int
			expires sql.NullInt64
		)
		if err := rows.Scan(&c.ID, &c.Email, &c.Name, &c.Role, &enabled, &blocked, &expires); err != nil {
			return nil, err
		}
		c.UserEnabled = enabled != 0
		c.AdminBlocked = blocked != 0
		if expires.Valid {
			v := expires.Int64
			c.LinkExpiresAt = &v
		}
		list = append(list, c)
	}
	return list, rows.Err()
}

// DigestDownloadStats aggregates download.serve rows with status 200/206 for
// every user in one query. 304 responses are cache validations, not transfers.
func (s *Store) DigestDownloadStats(ctx context.Context, from, to int64) (map[int64]DigestDownloadStat, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT actor_id, COUNT(*), COALESCE(SUM(response_bytes), 0)
		   FROM audit_logs
		  WHERE audit_type='download.serve'
		    AND status_code IN (200, 206)
		    AND actor_id IS NOT NULL
		    AND created_at >= ? AND created_at < ?
		  GROUP BY actor_id`, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	stats := make(map[int64]DigestDownloadStat)
	for rows.Next() {
		var (
			userID int64
			stat   DigestDownloadStat
		)
		if err := rows.Scan(&userID, &stat.Count, &stat.Bytes); err != nil {
			return nil, err
		}
		stats[userID] = stat
	}
	return stats, rows.Err()
}

// DigestRecentVersions returns the newest version per artifact created inside
// the window, newest first, limited to max artifacts.
func (s *Store) DigestRecentVersions(ctx context.Context, from, to int64, limit int) ([]DigestRecentVersion, error) {
	if limit <= 0 {
		limit = 3
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT artifact_id, slug, version_id, sha256, created_at
		  FROM (
		        SELECT v.artifact_id,
		               a.slug AS slug,
		               v.id AS version_id,
		               v.sha256,
		               v.created_at,
		               ROW_NUMBER() OVER (
		                   PARTITION BY v.artifact_id
		                   ORDER BY v.created_at DESC, v.id DESC
		               ) AS rn
		          FROM artifact_versions v
		          JOIN artifacts a ON a.id = v.artifact_id
		         WHERE v.created_at >= ? AND v.created_at < ?
		       )
		 WHERE rn = 1
		 ORDER BY created_at DESC, version_id DESC
		 LIMIT ?`, from, to, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []DigestRecentVersion
	for rows.Next() {
		var v DigestRecentVersion
		if err := rows.Scan(&v.ArtifactID, &v.Slug, &v.VersionID, &v.SHA256, &v.CreatedAt); err != nil {
			return nil, err
		}
		list = append(list, v)
	}
	return list, rows.Err()
}

// WeeklyDigestQueued reports whether one dedupe key already has an outbox row.
func (s *Store) WeeklyDigestQueued(ctx context.Context, dedupeKey string) (bool, error) {
	var exists int
	err := s.db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM email_outbox WHERE template='weekly_digest' AND dedupe_key=?)`,
		dedupeKey).Scan(&exists)
	return exists != 0, err
}

// WeeklyDigestExistsForPeriod reports whether any weekly digest row exists for
// the period identified by its period_end Unix timestamp. Startup catch-up
// uses it to avoid filling a period that was already processed (even partially).
func (s *Store) WeeklyDigestExistsForPeriod(ctx context.Context, periodEnd int64) (bool, error) {
	var exists int
	err := s.db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM email_outbox
		                WHERE template='weekly_digest' AND dedupe_key LIKE ?)`,
		fmt.Sprintf("weekly:%d:%%", periodEnd)).Scan(&exists)
	return exists != 0, err
}

// SetWeeklyDigest updates only the weekly digest switch. It is idempotent.
func (s *Store) SetWeeklyDigest(ctx context.Context, userID int64, enabled bool) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE users SET notify_weekly_digest=?, updated_at=unixepoch()
		  WHERE id=? AND deleted_at IS NULL`, boolInt(enabled), userID)
	return err
}

// SetNodeDiffNotify updates only the node diff switch.
func (s *Store) SetNodeDiffNotify(ctx context.Context, userID int64, enabled bool) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE users SET notify_node_diff=?, updated_at=unixepoch()
		  WHERE id=? AND deleted_at IS NULL`, boolInt(enabled), userID)
	return err
}

// NodeDiffRecipients returns the user IDs that opted into update mail and node
// diffs. Admin recipients added by config are absent unless they opted in too.
func (s *Store) NodeDiffRecipients(ctx context.Context) (map[int64]bool, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id FROM users
		  WHERE status='active' AND deleted_at IS NULL
		    AND notify_updates=1 AND notify_node_diff=1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	ids := make(map[int64]bool)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids[id] = true
	}
	return ids, rows.Err()
}

// FailPendingWeeklyDigest marks queued weekly digest rows for one address or
// user as failed. Unsubscribe calls it so a mail claimed after the switch was
// turned off is not delivered. The dedupe key covers rows queued to an older
// address before an email change. Only pending rows are touched; a row already
// being sent is left to the worker.
func (s *Store) FailPendingWeeklyDigest(ctx context.Context, email string, userID int64, reason string) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE email_outbox
		    SET status='failed', last_error=?
		  WHERE template='weekly_digest' AND status='pending'
		    AND (to_email=? OR dedupe_key LIKE ?)`,
		reason, strings.ToLower(strings.TrimSpace(email)), fmt.Sprintf("weekly:%%:%d", userID))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
