package store

import (
	"context"
	"database/sql"
	"errors"
)

func (r *tokenRepo) Create(ctx context.Context, t *OneTimeToken) error {
	res, err := r.db.ExecContext(ctx,
		`INSERT INTO one_time_tokens (user_id, purpose, token_hash, expires_at, consumed_at, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		t.UserID, t.Purpose, t.TokenHash, t.ExpiresAt, t.ConsumedAt, t.CreatedAt)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	t.ID = id
	return nil
}

func (r *tokenRepo) GetByHash(ctx context.Context, hash []byte) (*OneTimeToken, error) {
	var t OneTimeToken
	var c sql.NullInt64
	err := r.db.QueryRowContext(ctx,
		`SELECT id, user_id, purpose, token_hash, expires_at, consumed_at, created_at FROM one_time_tokens WHERE token_hash=?`,
		hash).Scan(&t.ID, &t.UserID, &t.Purpose, &t.TokenHash, &t.ExpiresAt, &c, &t.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if c.Valid {
		t.ConsumedAt = &c.Int64
	}
	return &t, err
}

func (r *tokenRepo) Consume(ctx context.Context, hash []byte) (userID int64, purpose string, err error) {
	res, err := r.db.ExecContext(ctx,
		`UPDATE one_time_tokens SET consumed_at=unixepoch()
		 WHERE token_hash=? AND consumed_at IS NULL AND expires_at > unixepoch()`, hash)
	if err != nil {
		return 0, "", err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return 0, "", ErrNotFound
	}
	// read-back to return metadata
	var t OneTimeToken
	var c sql.NullInt64
	err = r.db.QueryRowContext(ctx,
		`SELECT id, user_id, purpose, token_hash, expires_at, consumed_at, created_at FROM one_time_tokens WHERE token_hash=?`,
		hash).Scan(&t.ID, &t.UserID, &t.Purpose, &t.TokenHash, &t.ExpiresAt, &c, &t.CreatedAt)
	if err != nil {
		return 0, "", err
	}
	return t.UserID, t.Purpose, nil
}

func (r *tokenRepo) InvalidateUserPurpose(ctx context.Context, userID int64, purpose string) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE one_time_tokens SET consumed_at=unixepoch() WHERE user_id=? AND purpose=? AND consumed_at IS NULL`, userID, purpose)
	return err
}

func (r *tokenRepo) DeleteExpired(ctx context.Context, now int64) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM one_time_tokens
		WHERE expires_at <= ? OR (consumed_at IS NOT NULL AND consumed_at <= ?)`, now, now-86400)
	return err
}
