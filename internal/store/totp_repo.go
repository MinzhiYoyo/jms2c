package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// ErrTOTPAlreadyConfirmed reports that UpsertPending or Confirm found a
// confirmed user_totp row. Pending rows may be replaced; confirmed rows may
// only be removed through DeleteByUser.
var ErrTOTPAlreadyConfirmed = errors.New("store: totp is already confirmed")

// UserTOTP is the single user_totp row of a user. ConfirmedAt is nil while the
// enrollment flow is still pending. SecretCiphertext and SecretNonce are
// opaque AES-GCM output; this package never decrypts them.
type UserTOTP struct {
	UserID           int64
	SecretCiphertext []byte
	SecretNonce      []byte
	KeyVersion       int
	ConfirmedAt      *int64
	LastUsedStep     int64
	CreatedAt        int64
	UpdatedAt        int64
}

// Confirmed reports whether the row is an active TOTP registration.
func (t *UserTOTP) Confirmed() bool { return t != nil && t.ConfirmedAt != nil }

// RecoveryCode is one row of user_recovery_codes. CodeHash is an HMAC over the
// normalized code and the auth key; the plaintext code is never stored.
type RecoveryCode struct {
	ID         int64
	UserID     int64
	CodeHash   []byte
	ConsumedAt *int64
	CreatedAt  int64
}

// MFAChallenge is one short-lived second-factor challenge. IDHash is the
// SHA-256 of the raw cookie token; the raw token only lives in the cookie.
type MFAChallenge struct {
	IDHash        []byte
	UserID        int64
	CSRFToken     string
	Remember      bool
	ReturnTo      string
	Attempts      int
	CreatedAt     int64
	LastAttemptAt *int64
	ExpiresAt     int64
}

// MFAStatus is the display-safe 2FA state of one user. Pending means an
// enrollment row exists but has not been confirmed yet.
type MFAStatus struct {
	Enabled                bool
	Pending                bool
	ConfirmedAt            *int64
	RecoveryCodesRemaining int
}

// TOTPRepo is the persistence model for TOTP registrations, recovery codes and
// login challenges. It is defined here so the stable Store/Tx method blocks in
// store.go stay untouched.
type TOTPRepo interface {
	GetByUser(ctx context.Context, userID int64) (*UserTOTP, error)
	HasAny(ctx context.Context) (bool, error)
	UpsertPending(ctx context.Context, totp *UserTOTP) error
	Confirm(ctx context.Context, userID int64, confirmedAt, lastUsedStep int64) error
	UpdateLastUsedStep(ctx context.Context, userID, step, updatedAt int64) (bool, error)
	DeleteByUser(ctx context.Context, userID int64) error
	DeletePendingOlderThan(ctx context.Context, before int64) (int64, error)

	CreateRecoveryCodes(ctx context.Context, userID int64, codeHashes [][]byte, createdAt int64) error
	ListRecoveryCodes(ctx context.Context, userID int64) ([]RecoveryCode, error)
	ConsumeRecoveryCode(ctx context.Context, userID int64, codeHash []byte, consumedAt int64) (bool, error)
	CountRemainingRecoveryCodes(ctx context.Context, userID int64) (int, error)

	CreateChallenge(ctx context.Context, challenge *MFAChallenge) error
	GetChallenge(ctx context.Context, idHash []byte) (*MFAChallenge, error)
	TouchChallengeAttempt(ctx context.Context, idHash []byte, at int64) (int, error)
	ConsumeChallenge(ctx context.Context, idHash []byte) (bool, error)
	DeleteChallenge(ctx context.Context, idHash []byte) error
	DeleteChallengesByUser(ctx context.Context, userID int64) (int64, error)
	DeleteExpiredChallenges(ctx context.Context, now int64) (int64, error)
}

// TOTP returns the TOTP repository.
func (s *Store) TOTP() TOTPRepo { return &totpRepo{s.db} }

// TOTP returns the TOTP repository bound to the caller's transaction.
func (tx *Tx) TOTP() TOTPRepo { return &totpRepo{tx.db} }

type totpRepo struct{ db execer }

var _ TOTPRepo = (*totpRepo)(nil)

const userTOTPColumns = `user_id, secret_ciphertext, secret_nonce, key_version,
	confirmed_at, last_used_step, created_at, updated_at`

func (r *totpRepo) GetByUser(ctx context.Context, userID int64) (*UserTOTP, error) {
	row := r.db.QueryRowContext(ctx,
		`SELECT `+userTOTPColumns+` FROM user_totp WHERE user_id = ?`, userID)
	var t UserTOTP
	var confirmed sql.NullInt64
	if err := row.Scan(
		&t.UserID, &t.SecretCiphertext, &t.SecretNonce, &t.KeyVersion,
		&confirmed, &t.LastUsedStep, &t.CreatedAt, &t.UpdatedAt,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if confirmed.Valid {
		value := confirmed.Int64
		t.ConfirmedAt = &value
	}
	return &t, nil
}

// HasAny reports whether any user_totp row exists, including pending rows. It
// lets startup refuse to generate a new auth.key when existing secrets would
// become unreadable.
func (r *totpRepo) HasAny(ctx context.Context) (bool, error) {
	var found int
	if err := r.db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM user_totp)`).Scan(&found); err != nil {
		return false, err
	}
	return found != 0, nil
}

// UpsertPending inserts a pending registration or replaces an existing pending
// one. A confirmed row is never overwritten and yields ErrTOTPAlreadyConfirmed.
func (r *totpRepo) UpsertPending(ctx context.Context, totp *UserTOTP) error {
	if totp == nil {
		return errors.New("store: totp row is required")
	}
	version := totp.KeyVersion
	if version <= 0 {
		version = 1
	}
	createdAt := totp.CreatedAt
	if createdAt <= 0 {
		createdAt = unixNow()
	}
	updatedAt := totp.UpdatedAt
	if updatedAt <= 0 {
		updatedAt = createdAt
	}

	res, err := r.db.ExecContext(ctx, `
		INSERT INTO user_totp (
			user_id, secret_ciphertext, secret_nonce, key_version,
			confirmed_at, last_used_step, created_at, updated_at
		) VALUES (?, ?, ?, ?, NULL, 0, ?, ?)
		ON CONFLICT(user_id) DO UPDATE SET
			secret_ciphertext = excluded.secret_ciphertext,
			secret_nonce = excluded.secret_nonce,
			key_version = excluded.key_version,
			confirmed_at = NULL,
			last_used_step = 0,
			created_at = excluded.created_at,
			updated_at = excluded.updated_at
		WHERE user_totp.confirmed_at IS NULL`,
		totp.UserID, totp.SecretCiphertext, totp.SecretNonce, version,
		createdAt, updatedAt)
	if err != nil {
		return fmt.Errorf("store: upsert pending totp: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrTOTPAlreadyConfirmed
	}
	totp.KeyVersion = version
	totp.ConfirmedAt = nil
	totp.LastUsedStep = 0
	totp.CreatedAt = createdAt
	totp.UpdatedAt = updatedAt
	return nil
}

// Confirm marks a pending registration as active. Rows that are already
// confirmed yield ErrTOTPAlreadyConfirmed; a missing row yields ErrNotFound.
func (r *totpRepo) Confirm(ctx context.Context, userID int64, confirmedAt, lastUsedStep int64) error {
	res, err := r.db.ExecContext(ctx, `
		UPDATE user_totp
		   SET confirmed_at = ?, last_used_step = ?, updated_at = ?
		 WHERE user_id = ? AND confirmed_at IS NULL`,
		confirmedAt, lastUsedStep, confirmedAt, userID)
	if err != nil {
		return fmt.Errorf("store: confirm totp: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected > 0 {
		return nil
	}

	var confirmed sql.NullInt64
	err = r.db.QueryRowContext(ctx,
		`SELECT confirmed_at FROM user_totp WHERE user_id = ?`, userID).Scan(&confirmed)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if confirmed.Valid {
		return ErrTOTPAlreadyConfirmed
	}
	return ErrNotFound
}

// UpdateLastUsedStep advances last_used_step only when step is strictly greater
// than the stored value, making TOTP replay protection atomic.
func (r *totpRepo) UpdateLastUsedStep(ctx context.Context, userID, step, updatedAt int64) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE user_totp
		   SET last_used_step = ?, updated_at = ?
		 WHERE user_id = ? AND confirmed_at IS NOT NULL AND last_used_step < ?`,
		step, updatedAt, userID, step)
	if err != nil {
		return false, fmt.Errorf("store: update totp last used step: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

// DeleteByUser removes the TOTP registration and every recovery code of a user
// in one transaction.
func (r *totpRepo) DeleteByUser(ctx context.Context, userID int64) error {
	return r.inTx(ctx, func(db execer) error {
		if _, err := db.ExecContext(ctx,
			`DELETE FROM user_recovery_codes WHERE user_id = ?`, userID); err != nil {
			return fmt.Errorf("store: delete recovery codes: %w", err)
		}
		if _, err := db.ExecContext(ctx,
			`DELETE FROM user_totp WHERE user_id = ?`, userID); err != nil {
			return fmt.Errorf("store: delete totp: %w", err)
		}
		return nil
	})
}

// DeletePendingOlderThan removes unconfirmed registrations created before the
// cutoff. Confirmed registrations are never touched.
func (r *totpRepo) DeletePendingOlderThan(ctx context.Context, before int64) (int64, error) {
	if before <= 0 {
		return 0, nil
	}
	res, err := r.db.ExecContext(ctx, `
		DELETE FROM user_totp
		 WHERE confirmed_at IS NULL AND created_at < ?`, before)
	if err != nil {
		return 0, fmt.Errorf("store: delete pending totp: %w", err)
	}
	return res.RowsAffected()
}

// CreateRecoveryCodes replaces all recovery codes of a user in one
// transaction. Callers may pass a Tx repository to participate in a larger
// transaction; a Store repository starts its own.
func (r *totpRepo) CreateRecoveryCodes(ctx context.Context, userID int64, codeHashes [][]byte, createdAt int64) error {
	if userID <= 0 {
		return errors.New("store: recovery codes need a user ID")
	}
	if createdAt <= 0 {
		createdAt = unixNow()
	}
	return r.inTx(ctx, func(db execer) error {
		if _, err := db.ExecContext(ctx,
			`DELETE FROM user_recovery_codes WHERE user_id = ?`, userID); err != nil {
			return fmt.Errorf("store: delete old recovery codes: %w", err)
		}
		for _, hash := range codeHashes {
			if _, err := db.ExecContext(ctx, `
				INSERT INTO user_recovery_codes (user_id, code_hash, consumed_at, created_at)
				VALUES (?, ?, NULL, ?)`, userID, hash, createdAt); err != nil {
				return fmt.Errorf("store: insert recovery code: %w", err)
			}
		}
		return nil
	})
}

// ListRecoveryCodes returns every recovery code of a user, including consumed
// rows. Callers must not render CodeHash.
func (r *totpRepo) ListRecoveryCodes(ctx context.Context, userID int64) ([]RecoveryCode, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, user_id, code_hash, consumed_at, created_at
		  FROM user_recovery_codes
		 WHERE user_id = ?
		 ORDER BY id`, userID)
	if err != nil {
		return nil, fmt.Errorf("store: list recovery codes: %w", err)
	}
	defer rows.Close()

	out := make([]RecoveryCode, 0, 10)
	for rows.Next() {
		var code RecoveryCode
		var consumed sql.NullInt64
		if err := rows.Scan(&code.ID, &code.UserID, &code.CodeHash, &consumed, &code.CreatedAt); err != nil {
			return nil, err
		}
		if consumed.Valid {
			value := consumed.Int64
			code.ConsumedAt = &value
		}
		out = append(out, code)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ConsumeRecoveryCode atomically marks an unused matching code as consumed.
// The boolean reports whether this call won the race.
func (r *totpRepo) ConsumeRecoveryCode(ctx context.Context, userID int64, codeHash []byte, consumedAt int64) (bool, error) {
	if len(codeHash) == 0 {
		return false, nil
	}
	if consumedAt <= 0 {
		consumedAt = unixNow()
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE user_recovery_codes
		   SET consumed_at = ?
		 WHERE user_id = ? AND code_hash = ? AND consumed_at IS NULL`,
		consumedAt, userID, codeHash)
	if err != nil {
		return false, fmt.Errorf("store: consume recovery code: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

// CountRemainingRecoveryCodes counts unconsumed recovery codes.
func (r *totpRepo) CountRemainingRecoveryCodes(ctx context.Context, userID int64) (int, error) {
	var count int
	err := r.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM user_recovery_codes
		 WHERE user_id = ? AND consumed_at IS NULL`, userID).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("store: count recovery codes: %w", err)
	}
	return count, nil
}

// CreateChallenge stores a login second-factor challenge.
func (r *totpRepo) CreateChallenge(ctx context.Context, challenge *MFAChallenge) error {
	if challenge == nil || len(challenge.IDHash) == 0 {
		return errors.New("store: challenge needs an ID hash")
	}
	createdAt := challenge.CreatedAt
	if createdAt <= 0 {
		createdAt = unixNow()
	}
	expiresAt := challenge.ExpiresAt
	if expiresAt <= 0 {
		expiresAt = createdAt + 300
	}
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO mfa_challenges (
			id_hash, user_id, csrf_token, remember, return_to,
			attempts, created_at, last_attempt_at, expires_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		challenge.IDHash, challenge.UserID, challenge.CSRFToken,
		boolInt(challenge.Remember), challenge.ReturnTo, challenge.Attempts,
		createdAt, challenge.LastAttemptAt, expiresAt)
	if err != nil {
		return fmt.Errorf("store: create mfa challenge: %w", err)
	}
	challenge.CreatedAt = createdAt
	challenge.ExpiresAt = expiresAt
	return nil
}

// GetChallenge loads a challenge by its ID hash. Missing rows yield ErrNotFound.
func (r *totpRepo) GetChallenge(ctx context.Context, idHash []byte) (*MFAChallenge, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT id_hash, user_id, csrf_token, remember, return_to,
		       attempts, created_at, last_attempt_at, expires_at
		  FROM mfa_challenges
		 WHERE id_hash = ?`, idHash)
	var challenge MFAChallenge
	var remember int
	var lastAttempt sql.NullInt64
	if err := row.Scan(
		&challenge.IDHash, &challenge.UserID, &challenge.CSRFToken, &remember,
		&challenge.ReturnTo, &challenge.Attempts, &challenge.CreatedAt,
		&lastAttempt, &challenge.ExpiresAt,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	challenge.Remember = remember != 0
	if lastAttempt.Valid {
		value := lastAttempt.Int64
		challenge.LastAttemptAt = &value
	}
	return &challenge, nil
}

// TouchChallengeAttempt increments and returns the attempt count of a
// challenge. A missing row yields ErrNotFound.
func (r *totpRepo) TouchChallengeAttempt(ctx context.Context, idHash []byte, at int64) (int, error) {
	if at <= 0 {
		at = unixNow()
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE mfa_challenges
		   SET attempts = attempts + 1, last_attempt_at = ?
		 WHERE id_hash = ?`, at, idHash)
	if err != nil {
		return 0, fmt.Errorf("store: touch mfa challenge: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if affected == 0 {
		return 0, ErrNotFound
	}
	var attempts int
	err = r.db.QueryRowContext(ctx,
		`SELECT attempts FROM mfa_challenges WHERE id_hash = ?`, idHash).Scan(&attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	return attempts, nil
}

// ConsumeChallenge atomically deletes a challenge and reports whether this call
// removed it. It is the success path: only one concurrent attempt can win.
func (r *totpRepo) ConsumeChallenge(ctx context.Context, idHash []byte) (bool, error) {
	res, err := r.db.ExecContext(ctx,
		`DELETE FROM mfa_challenges WHERE id_hash = ?`, idHash)
	if err != nil {
		return false, fmt.Errorf("store: consume mfa challenge: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

// DeleteChallenge removes one challenge. Deleting an already missing row is a
// no-op so cancel and cleanup paths stay idempotent.
func (r *totpRepo) DeleteChallenge(ctx context.Context, idHash []byte) error {
	_, err := r.ConsumeChallenge(ctx, idHash)
	return err
}

// DeleteChallengesByUser removes every pending challenge of a user.
func (r *totpRepo) DeleteChallengesByUser(ctx context.Context, userID int64) (int64, error) {
	res, err := r.db.ExecContext(ctx,
		`DELETE FROM mfa_challenges WHERE user_id = ?`, userID)
	if err != nil {
		return 0, fmt.Errorf("store: delete user mfa challenges: %w", err)
	}
	return res.RowsAffected()
}

// DeleteExpiredChallenges removes challenges whose expiry is at or before now.
func (r *totpRepo) DeleteExpiredChallenges(ctx context.Context, now int64) (int64, error) {
	if now <= 0 {
		now = unixNow()
	}
	res, err := r.db.ExecContext(ctx,
		`DELETE FROM mfa_challenges WHERE expires_at <= ?`, now)
	if err != nil {
		return 0, fmt.Errorf("store: delete expired mfa challenges: %w", err)
	}
	return res.RowsAffected()
}

// inTx reuses the caller's transaction when the repository was obtained from a
// Tx, and starts a local transaction for Store-level calls. The pool has a
// single connection, so opening a nested transaction would deadlock.
func (r *totpRepo) inTx(ctx context.Context, fn func(execer) error) error {
	if db, ok := r.db.(*sql.DB); ok {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if err := fn(tx); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("store: commit totp transaction: %w", err)
		}
		return nil
	}
	return fn(r.db)
}
