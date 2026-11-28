package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

const (
	// OIDCStateModeLogin is an authorization request that starts a new session.
	OIDCStateModeLogin = "login"
	// OIDCStateModeBind is an authorization request that attaches an identity
	// to the already signed-in user.
	OIDCStateModeBind = "bind"
)

// UserIdentity is one external OIDC identity bound to a local user
// EmailAtProvider is display and audit data only and never changes users.email.
type UserIdentity struct {
	ID              int64
	UserID          int64
	ProviderID      string
	Issuer          string
	Subject         string
	EmailAtProvider string
	CreatedAt       int64
	LastLoginAt     *int64
	LastEmailAt     *int64
}

// OIDCState is one short-lived, one-time authorization request. StateHash is
// the SHA-256 of the state value in the URL and Cookie; Nonce and PKCEVerifier
// are never logged or stored outside this row.
type OIDCState struct {
	StateHash    []byte
	ProviderID   string
	Nonce        string
	PKCEVerifier string
	Mode         string
	UserID       *int64
	ReturnTo     string
	CreatedAt    int64
	ExpiresAt    int64
	ConsumedAt   *int64
}

// IdentityRepo persists OIDC identities and one-time authorization states.
// It is defined here so the stable Store/Tx method blocks in store.go stay
// untouched.
type IdentityRepo interface {
	// CreateState inserts one authorization request. StateHash must be a
	// SHA-256 value and state_hash is the primary key.
	CreateState(ctx context.Context, state *OIDCState) error
	// ConsumeState atomically marks an unconsumed state as consumed and
	// returns that row. A missing or already consumed row yields ErrNotFound.
	ConsumeState(ctx context.Context, stateHash []byte, consumedAt int64) (*OIDCState, error)
	// GetState returns a state row in any state, or ErrNotFound.
	GetState(ctx context.Context, stateHash []byte) (*OIDCState, error)
	// CleanupStates deletes expired rows and rows consumed more than 24 hours
	// before now. It returns the number of removed rows.
	CleanupStates(ctx context.Context, now int64) (int64, error)

	// CreateIdentity inserts a binding and writes the generated ID back.
	CreateIdentity(ctx context.Context, identity *UserIdentity) error
	// GetByProviderSubject returns the binding for one external identity.
	GetByProviderSubject(ctx context.Context, providerID, subject string) (*UserIdentity, error)
	// GetByUserProvider returns a user's binding for one provider.
	GetByUserProvider(ctx context.Context, userID int64, providerID string) (*UserIdentity, error)
	// ListByUser returns every binding of a user ordered by creation.
	ListByUser(ctx context.Context, userID int64) ([]UserIdentity, error)
	// GetByID returns one binding by its local ID.
	GetByID(ctx context.Context, id int64) (*UserIdentity, error)
	// DeleteIdentity removes one binding. A missing row yields ErrNotFound.
	DeleteIdentity(ctx context.Context, id int64) error
	// TouchIdentityLogin records a successful bound login and updates the
	// provider-side email. LastEmailAt only advances when the email changes.
	TouchIdentityLogin(ctx context.Context, id int64, email string, at int64) error
	// CountByProviderSubject counts bindings for a (provider, subject) pair.
	CountByProviderSubject(ctx context.Context, providerID, subject string) (int, error)
}

// Identity returns the OIDC identity repository.
func (s *Store) Identity() IdentityRepo { return &identityRepo{s.db} }

// Identity returns the OIDC identity repository bound to the transaction.
func (tx *Tx) Identity() IdentityRepo { return &identityRepo{tx.db} }

type identityRepo struct{ db execer }

var _ IdentityRepo = (*identityRepo)(nil)

const userIdentityColumns = `id, user_id, provider_id, issuer, subject,
	email_at_provider, created_at, last_login_at, last_email_at`

const oidcStateColumns = `state_hash, provider_id, nonce, pkce_verifier, mode,
	user_id, return_to, created_at, expires_at, consumed_at`

// CreateState stores one authorization request. Timestamps default to now and
// now+10 minutes when the caller leaves them zero.
func (r *identityRepo) CreateState(ctx context.Context, state *OIDCState) error {
	if state == nil {
		return errors.New("store: oidc state is required")
	}
	if len(state.StateHash) != sha256.Size {
		return errors.New("store: oidc state hash must be a SHA-256 value")
	}
	if strings.TrimSpace(state.ProviderID) == "" {
		return errors.New("store: oidc state needs a provider ID")
	}
	if state.Nonce == "" || state.PKCEVerifier == "" {
		return errors.New("store: oidc state needs a nonce and PKCE verifier")
	}
	switch state.Mode {
	case OIDCStateModeLogin:
		if state.UserID != nil {
			return errors.New("store: login state must not carry a user ID")
		}
	case OIDCStateModeBind:
		if state.UserID == nil || *state.UserID <= 0 {
			return errors.New("store: bind state needs a user ID")
		}
	default:
		return fmt.Errorf("store: invalid oidc state mode %q", state.Mode)
	}

	createdAt := state.CreatedAt
	if createdAt <= 0 {
		createdAt = unixNow()
	}
	expiresAt := state.ExpiresAt
	if expiresAt <= 0 {
		expiresAt = createdAt + 600
	}
	if expiresAt <= createdAt {
		return errors.New("store: oidc state expiry must follow creation")
	}

	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO oidc_states (
			state_hash, provider_id, nonce, pkce_verifier, mode,
			user_id, return_to, created_at, expires_at, consumed_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
		state.StateHash, state.ProviderID, state.Nonce, state.PKCEVerifier,
		state.Mode, state.UserID, state.ReturnTo, createdAt, expiresAt); err != nil {
		return fmt.Errorf("store: create oidc state: %w", err)
	}
	state.CreatedAt = createdAt
	state.ExpiresAt = expiresAt
	state.ConsumedAt = nil
	return nil
}

// ConsumeState is a single UPDATE with RETURNING, so exactly one caller can win
// the race for a state. Expired but unconsumed rows are still returned; the
// caller decides whether the expiry is fatal.
func (r *identityRepo) ConsumeState(ctx context.Context, stateHash []byte, consumedAt int64) (*OIDCState, error) {
	if len(stateHash) == 0 {
		return nil, ErrNotFound
	}
	if consumedAt <= 0 {
		consumedAt = unixNow()
	}
	row := r.db.QueryRowContext(ctx, `
		UPDATE oidc_states
		   SET consumed_at = ?
		 WHERE state_hash = ? AND consumed_at IS NULL
		RETURNING `+oidcStateColumns, consumedAt, stateHash)
	return scanOIDCState(row)
}

// GetState loads a state without consuming it.
func (r *identityRepo) GetState(ctx context.Context, stateHash []byte) (*OIDCState, error) {
	row := r.db.QueryRowContext(ctx,
		`SELECT `+oidcStateColumns+` FROM oidc_states WHERE state_hash = ?`, stateHash)
	return scanOIDCState(row)
}

// CleanupStates removes rows that can no longer matter: unconsumed states past
// their expiry, and states consumed more than 24 hours ago. Consumed rows are
// retained for troubleshooting as described in the spec.
func (r *identityRepo) CleanupStates(ctx context.Context, now int64) (int64, error) {
	if now <= 0 {
		now = unixNow()
	}
	res, err := r.db.ExecContext(ctx, `
		DELETE FROM oidc_states
		 WHERE (consumed_at IS NULL AND expires_at <= ?)
		    OR (consumed_at IS NOT NULL AND consumed_at <= ?)`, now, now-86400)
	if err != nil {
		return 0, fmt.Errorf("store: cleanup oidc states: %w", err)
	}
	return res.RowsAffected()
}

// CreateIdentity inserts one binding. Unique-index violations are returned
// unchanged so the service can map them to an identity conflict.
func (r *identityRepo) CreateIdentity(ctx context.Context, identity *UserIdentity) error {
	if identity == nil {
		return errors.New("store: identity is required")
	}
	if identity.UserID <= 0 {
		return errors.New("store: identity needs a user ID")
	}
	if strings.TrimSpace(identity.ProviderID) == "" ||
		strings.TrimSpace(identity.Issuer) == "" ||
		strings.TrimSpace(identity.Subject) == "" {
		return errors.New("store: identity needs provider, issuer and subject")
	}
	createdAt := identity.CreatedAt
	if createdAt <= 0 {
		createdAt = unixNow()
	}
	res, err := r.db.ExecContext(ctx, `
		INSERT INTO user_identities (
			user_id, provider_id, issuer, subject, email_at_provider,
			created_at, last_login_at, last_email_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		identity.UserID, identity.ProviderID, identity.Issuer, identity.Subject,
		identity.EmailAtProvider, createdAt, identity.LastLoginAt, identity.LastEmailAt)
	if err != nil {
		return fmt.Errorf("store: create identity: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	identity.ID = id
	identity.CreatedAt = createdAt
	return nil
}

// GetByProviderSubject returns the user bound to one external identity.
func (r *identityRepo) GetByProviderSubject(ctx context.Context, providerID, subject string) (*UserIdentity, error) {
	row := r.db.QueryRowContext(ctx,
		`SELECT `+userIdentityColumns+`
		   FROM user_identities
		  WHERE provider_id = ? AND subject = ?`, providerID, subject)
	return scanUserIdentity(row)
}

// GetByUserProvider returns a user's single binding for a provider.
func (r *identityRepo) GetByUserProvider(ctx context.Context, userID int64, providerID string) (*UserIdentity, error) {
	row := r.db.QueryRowContext(ctx,
		`SELECT `+userIdentityColumns+`
		   FROM user_identities
		  WHERE user_id = ? AND provider_id = ?`, userID, providerID)
	return scanUserIdentity(row)
}

// ListByUser returns every binding of a user, oldest first.
func (r *identityRepo) ListByUser(ctx context.Context, userID int64) ([]UserIdentity, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT `+userIdentityColumns+`
		   FROM user_identities
		  WHERE user_id = ?
		  ORDER BY created_at, id`, userID)
	if err != nil {
		return nil, fmt.Errorf("store: list identities: %w", err)
	}
	defer rows.Close()

	out := make([]UserIdentity, 0, 2)
	for rows.Next() {
		identity, err := scanUserIdentity(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *identity)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// GetByID returns one binding by its local row ID.
func (r *identityRepo) GetByID(ctx context.Context, id int64) (*UserIdentity, error) {
	row := r.db.QueryRowContext(ctx,
		`SELECT `+userIdentityColumns+` FROM user_identities WHERE id = ?`, id)
	return scanUserIdentity(row)
}

// DeleteIdentity removes one binding. Concurrent deletes are idempotent from
// the caller's perspective: the loser gets ErrNotFound.
func (r *identityRepo) DeleteIdentity(ctx context.Context, id int64) error {
	res, err := r.db.ExecContext(ctx, `DELETE FROM user_identities WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete identity: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// TouchIdentityLogin updates the provider-side email and login timestamps.
// last_email_at only moves when the email actually changes.
func (r *identityRepo) TouchIdentityLogin(ctx context.Context, id int64, email string, at int64) error {
	if at <= 0 {
		at = unixNow()
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE user_identities
		   SET email_at_provider = ?,
		       last_login_at = ?,
		       last_email_at = CASE
		           WHEN email_at_provider = ? THEN last_email_at
		           ELSE ?
		       END
		 WHERE id = ?`, email, at, email, at, id)
	if err != nil {
		return fmt.Errorf("store: touch identity login: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// CountByProviderSubject counts bindings for one external identity. The unique
// index keeps this at zero or one; the method exists for diagnostics and tests.
func (r *identityRepo) CountByProviderSubject(ctx context.Context, providerID, subject string) (int, error) {
	var count int
	if err := r.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM user_identities
		 WHERE provider_id = ? AND subject = ?`, providerID, subject).Scan(&count); err != nil {
		return 0, fmt.Errorf("store: count identities: %w", err)
	}
	return count, nil
}

type identityScanner interface {
	Scan(dest ...any) error
}

func scanUserIdentity(scanner identityScanner) (*UserIdentity, error) {
	var identity UserIdentity
	var lastLogin, lastEmail sql.NullInt64
	err := scanner.Scan(
		&identity.ID, &identity.UserID, &identity.ProviderID, &identity.Issuer,
		&identity.Subject, &identity.EmailAtProvider, &identity.CreatedAt,
		&lastLogin, &lastEmail,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	identity.LastLoginAt = nullInt64Ptr(lastLogin)
	identity.LastEmailAt = nullInt64Ptr(lastEmail)
	return &identity, nil
}

func scanOIDCState(scanner identityScanner) (*OIDCState, error) {
	var state OIDCState
	var userID, consumedAt sql.NullInt64
	err := scanner.Scan(
		&state.StateHash, &state.ProviderID, &state.Nonce, &state.PKCEVerifier,
		&state.Mode, &userID, &state.ReturnTo, &state.CreatedAt,
		&state.ExpiresAt, &consumedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	state.UserID = nullInt64Ptr(userID)
	state.ConsumedAt = nullInt64Ptr(consumedAt)
	return &state, nil
}
