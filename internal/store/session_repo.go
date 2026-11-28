package store

import (
	"context"
	"database/sql"
	"errors"
)

func (r *sessionRepo) Create(ctx context.Context, s *Session) error {
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO sessions (id_hash, user_id, csrf_token, expires_at, last_seen_at, created_at, ip_hash, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		s.IDHash, s.UserID, s.CSRFToken, s.ExpiresAt, s.LastSeenAt, s.CreatedAt, s.IPHash, s.UserAgent)
	return err
}

func (r *sessionRepo) Get(ctx context.Context, idHash []byte) (*Session, error) {
	var s Session
	err := r.db.QueryRowContext(ctx,
		`SELECT id_hash, user_id, csrf_token, expires_at, last_seen_at, created_at, ip_hash, user_agent FROM sessions WHERE id_hash=?`,
		idHash).Scan(&s.IDHash, &s.UserID, &s.CSRFToken, &s.ExpiresAt, &s.LastSeenAt, &s.CreatedAt, &s.IPHash, &s.UserAgent)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &s, err
}

func (r *sessionRepo) Touch(ctx context.Context, idHash []byte, lastSeenAt int64) error {
	_, err := r.db.ExecContext(ctx, `UPDATE sessions SET last_seen_at=? WHERE id_hash=?`, lastSeenAt, idHash)
	return err
}

func (r *sessionRepo) Delete(ctx context.Context, idHash []byte) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash=?`, idHash)
	return err
}

func (r *sessionRepo) DeleteByUser(ctx context.Context, userID int64, keepIDHash []byte) error {
	if keepIDHash != nil {
		_, err := r.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=? AND id_hash != ?`, userID, keepIDHash)
		return err
	}
	_, err := r.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=?`, userID)
	return err
}

// DeleteByUserID 是 R3 命名别名：吊销指定用户的全部会话。
func (r *sessionRepo) DeleteByUserID(ctx context.Context, userID int64) error {
	return r.DeleteByUser(ctx, userID, nil)
}

func (r *sessionRepo) DeleteExpired(ctx context.Context, idleCutoff, now int64) error {
	// R3：会话只按 last_seen_at + 空闲超时过期；expires_at 不再是绝对过期，
	// 因此清理时不能因创建时间早于 idle 而删除仍活跃的会话。
	_ = now
	_, err := r.db.ExecContext(ctx, `DELETE FROM sessions WHERE last_seen_at <= ?`, idleCutoff)
	return err
}
