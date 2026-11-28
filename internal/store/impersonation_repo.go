package store

import (
	"context"
	"database/sql"
	"errors"
)

// ImpersonationSession is one read-only administrator impersonation session
// the separate impersonation cookie; the raw token is never stored.
type ImpersonationSession struct {
	ID               int64
	TokenHash        []byte
	AdminID          int64
	TargetUserID     int64
	AdminSessionHash []byte
	CSRFToken        string
	Reason           string
	CreatedAt        int64
	ExpiresAt        int64
	LastSeenAt       int64
	EndedAt          *int64
	EndReason        string
}

// ImpersonationRepo persists read-only impersonation sessions. Only one row per
// administrator may be active at a time; the partial unique index
// ux_impersonation_active_admin enforces that invariant in SQLite.
type ImpersonationRepo interface {
	// Create inserts a new active row and writes the generated ID back to s.
	Create(ctx context.Context, s *ImpersonationSession) error
	// GetActiveByTokenHash returns an active (ended_at IS NULL) row. It does not
	// check expires_at; the service decides whether the session has expired.
	GetActiveByTokenHash(ctx context.Context, tokenHash []byte) (*ImpersonationSession, error)
	// GetByTokenHash returns a row in any state. It exists so that stopping an
	// already-ended session stays idempotent.
	GetByTokenHash(ctx context.Context, tokenHash []byte) (*ImpersonationSession, error)
	// GetActiveByAdmin returns the administrator's active row, or ErrNotFound.
	GetActiveByAdmin(ctx context.Context, adminID int64) (*ImpersonationSession, error)
	// TouchLastSeen updates last_seen_at without extending expires_at.
	TouchLastSeen(ctx context.Context, id int64, lastSeenAt int64) error
	// End marks one active row as ended. It reports false when another caller
	// already ended the row, which makes concurrent ending idempotent.
	End(ctx context.Context, id int64, reason string, now int64) (bool, error)
	// EndByAdmin ends an administrator's active row and reports whether a row
	// was changed.
	EndByAdmin(ctx context.Context, adminID int64, reason string, now int64) (bool, error)
	// EndExpired ends every active row whose expires_at is at or before now
	// with end_reason=expired. It returns the rows this call actually ended so
	// the caller can write one system audit row per session.
	EndExpired(ctx context.Context, now int64) ([]ImpersonationSession, error)
	// CleanupEndedBefore deletes rows that ended before cutoff and abandoned
	// active rows whose expires_at fell before cutoff. It returns the number of
	// deleted rows.
	CleanupEndedBefore(ctx context.Context, cutoff int64) (int64, error)
}

type impersonationRepo struct{ db execer }

func (s *Store) Impersonation() ImpersonationRepo { return &impersonationRepo{s.db} }
func (tx *Tx) Impersonation() ImpersonationRepo   { return &impersonationRepo{tx.db} }

var impersonationCols = `id, token_hash, admin_id, target_user_id, admin_session_hash, csrf_token, reason, created_at, expires_at, last_seen_at, ended_at, end_reason`

func (r *impersonationRepo) Create(ctx context.Context, s *ImpersonationSession) error {
	res, err := r.db.ExecContext(ctx,
		`INSERT INTO impersonation_sessions
			(token_hash, admin_id, target_user_id, admin_session_hash, csrf_token, reason, created_at, expires_at, last_seen_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		s.TokenHash, s.AdminID, s.TargetUserID, s.AdminSessionHash, s.CSRFToken, s.Reason, s.CreatedAt, s.ExpiresAt, s.LastSeenAt)
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	s.ID = id
	return nil
}

func (r *impersonationRepo) GetActiveByTokenHash(ctx context.Context, tokenHash []byte) (*ImpersonationSession, error) {
	row := r.db.QueryRowContext(ctx, `SELECT `+impersonationCols+`
		FROM impersonation_sessions WHERE token_hash=? AND ended_at IS NULL`, tokenHash)
	return scanImpersonationSession(row)
}

func (r *impersonationRepo) GetByTokenHash(ctx context.Context, tokenHash []byte) (*ImpersonationSession, error) {
	row := r.db.QueryRowContext(ctx, `SELECT `+impersonationCols+`
		FROM impersonation_sessions WHERE token_hash=?`, tokenHash)
	return scanImpersonationSession(row)
}

func (r *impersonationRepo) GetActiveByAdmin(ctx context.Context, adminID int64) (*ImpersonationSession, error) {
	row := r.db.QueryRowContext(ctx, `SELECT `+impersonationCols+`
		FROM impersonation_sessions WHERE admin_id=? AND ended_at IS NULL`, adminID)
	return scanImpersonationSession(row)
}

func (r *impersonationRepo) TouchLastSeen(ctx context.Context, id int64, lastSeenAt int64) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE impersonation_sessions SET last_seen_at=? WHERE id=? AND ended_at IS NULL`,
		lastSeenAt, id)
	return err
}

func (r *impersonationRepo) End(ctx context.Context, id int64, reason string, now int64) (bool, error) {
	res, err := r.db.ExecContext(ctx,
		`UPDATE impersonation_sessions SET ended_at=?, end_reason=? WHERE id=? AND ended_at IS NULL`,
		now, reason, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func (r *impersonationRepo) EndByAdmin(ctx context.Context, adminID int64, reason string, now int64) (bool, error) {
	res, err := r.db.ExecContext(ctx,
		`UPDATE impersonation_sessions SET ended_at=?, end_reason=? WHERE admin_id=? AND ended_at IS NULL`,
		now, reason, adminID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func (r *impersonationRepo) EndExpired(ctx context.Context, now int64) ([]ImpersonationSession, error) {
	// Select first, then close the rows before running UPDATEs: the store uses a
	// single SQLite connection, so an open result set would block the writes.
	rows, err := r.db.QueryContext(ctx, `SELECT `+impersonationCols+`
		FROM impersonation_sessions WHERE ended_at IS NULL AND expires_at <= ?`, now)
	if err != nil {
		return nil, err
	}
	var candidates []ImpersonationSession
	for rows.Next() {
		s, err := scanImpersonationSession(rows)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		candidates = append(candidates, *s)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}

	ended := make([]ImpersonationSession, 0, len(candidates))
	for i := range candidates {
		changed, err := r.End(ctx, candidates[i].ID, "expired", now)
		if err != nil {
			return ended, err
		}
		if !changed {
			// Another process ended the row first.
			continue
		}
		endedAt := now
		candidates[i].EndedAt = &endedAt
		candidates[i].EndReason = "expired"
		ended = append(ended, candidates[i])
	}
	return ended, nil
}

func (r *impersonationRepo) CleanupEndedBefore(ctx context.Context, cutoff int64) (int64, error) {
	res, err := r.db.ExecContext(ctx,
		`DELETE FROM impersonation_sessions
		 WHERE (ended_at IS NOT NULL AND ended_at < ?)
		    OR (ended_at IS NULL AND expires_at < ?)`, cutoff, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

type impersonationScanner interface {
	Scan(dest ...any) error
}

func scanImpersonationSession(scanner impersonationScanner) (*ImpersonationSession, error) {
	var s ImpersonationSession
	var ended sql.NullInt64
	err := scanner.Scan(&s.ID, &s.TokenHash, &s.AdminID, &s.TargetUserID, &s.AdminSessionHash,
		&s.CSRFToken, &s.Reason, &s.CreatedAt, &s.ExpiresAt, &s.LastSeenAt, &ended, &s.EndReason)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	s.EndedAt = nullInt64Ptr(ended)
	return &s, nil
}
