// Package mfa implements TOTP enrollment, one-time recovery codes, second-factor
// login challenges and administrator reset on top of internal/auth/totp and
// internal/crypto/authkey.
//
// The service never returns secrets, submitted codes or recovery codes in
// errors or logs. Audit entries are written by the web layer.
package mfa

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"path/filepath"
	"strings"
	"time"

	"jms2c/internal/auth"
	"jms2c/internal/auth/totp"
	"jms2c/internal/config"
	"jms2c/internal/crypto/authkey"
	"jms2c/internal/store"
)

const (
	// RecoveryCodeCount is the number of recovery codes issued at enrollment or
	// regeneration.
	RecoveryCodeCount = 10
	// PendingTTL is how long a pending enrollment secret stays valid.
	PendingTTL = 10 * time.Minute
	// MaxChallengeAttempts is the per-challenge attempt budget.
	MaxChallengeAttempts = 5
	// EnrollmentPerHour limits StartEnrollment per user.
	EnrollmentPerHour = 5

	currentKeyVersion = 1
	defaultPerMinute  = 5
	defaultLockAfter  = 10
	defaultLockMins   = 15
)

// Sentinels callers can match with errors.Is. User-facing verification
// failures all wrap ErrInvalidCode; use FailureReason for audit reasons.
var (
	ErrDisabled          = errors.New("mfa: two-factor authentication is disabled")
	ErrNotAllowed        = errors.New("mfa: operation not allowed")
	ErrAlreadyEnabled    = errors.New("mfa: two-factor authentication is already enabled")
	ErrNotEnrolled       = errors.New("mfa: two-factor authentication is not enabled")
	ErrInvalidPassword   = errors.New("mfa: invalid password")
	ErrUserInactive      = errors.New("mfa: user is not active")
	ErrInvalidCode       = errors.New("mfa: invalid or expired code")
	ErrRateLimited       = errors.New("mfa: too many requests")
	ErrAdminSelfReset    = errors.New("mfa: administrators cannot reset their own 2FA")
	ErrAuthKeyMissing    = errors.New("mfa: auth.key is missing while user_totp rows exist")
	ErrCleanupFailed     = errors.New("mfa: credential cleanup failed; the change was rolled back")
	errSecretUnavailable = errors.New("mfa: totp secret is unavailable")
)

// Audit reasons for verification failures. They are intentionally more
// specific than the user-facing error message.
const (
	ReasonCodeInvalid      = "code_invalid"
	ReasonReplay           = "replay"
	ReasonRecoveryInvalid  = "recovery_invalid"
	ReasonChallengeExpired = "challenge_expired"
	ReasonChallengeInvalid = "challenge_invalid"
	ReasonTooManyAttempts  = "too_many_attempts"
)

// InvalidCodeError is the single user-facing verification failure. Error()
// never distinguishes TOTP, recovery, replay or expiry so callers can show it
// verbatim. Reason is for audit only.
type InvalidCodeError struct {
	Reason string
}

func (e *InvalidCodeError) Error() string { return "验证码无效或已过期" }

// Unwrap lets errors.Is(err, ErrInvalidCode) match every verification failure.
func (e *InvalidCodeError) Unwrap() error { return ErrInvalidCode }

// RateLimitError reports a per-minute limit or a temporary lock. Callers
// should map it to HTTP 429 and a Retry-After header.
type RateLimitError struct {
	RetryAfter time.Duration
}

func (e *RateLimitError) Error() string { return "mfa: too many requests" }

// Unwrap lets errors.Is(err, ErrRateLimited) match every rate-limit error.
func (e *RateLimitError) Unwrap() error { return ErrRateLimited }

// FailureReason returns the audit reason of an InvalidCodeError, or "".
func FailureReason(err error) string {
	var invalid *InvalidCodeError
	if errors.As(err, &invalid) {
		return invalid.Reason
	}
	return ""
}

// IsInvalidCode reports whether err is a unified verification failure.
func IsInvalidCode(err error) bool { return errors.Is(err, ErrInvalidCode) }

// IsRateLimited reports whether err is a rate-limit or lock error.
func IsRateLimited(err error) bool { return errors.Is(err, ErrRateLimited) }

// ValidateChallengeCSRF compares a submitted CSRF token with the challenge
// token in constant time.
func ValidateChallengeCSRF(challenge *store.MFAChallenge, submitted string) bool {
	if challenge == nil {
		return false
	}
	return auth.ValidateCSRF(challenge.CSRFToken, submitted)
}

// Status is the display-safe 2FA state of a user.
type Status = store.MFAStatus

// Enrollment is the one-time result of StartEnrollment. Secret and URI must be
// shown once and never logged.
type Enrollment struct {
	Secret    string
	URI       string
	ExpiresAt int64
}

// RecoveryCodes is the one-time plaintext list returned by ConfirmEnrollment
// and RegenerateRecovery. Only hashes are stored.
type RecoveryCodes []string

// Count returns the number of codes.
func (c RecoveryCodes) Count() int { return len(c) }

// VerifyResult describes a successful second-factor verification.
type VerifyResult struct {
	UserID       int64
	UsedRecovery bool
	Remaining    int
	Step         int64
	DriftStep    int64
}

// AdminResetResult carries the facts the web layer needs for audit and mail.
// The web layer supplies the session and token revocation as a CleanupFunc so it
// runs inside the reset transaction.
type AdminResetResult struct {
	TargetID             int64
	HadTOTP              bool
	HadPending           bool
	RecoveryCodesDeleted int
}

// CleanupFunc runs inside the transaction that disables or resets 2FA, after the
// TOTP rows are removed. The web layer uses it to revoke sessions and unused
// one-time tokens atomically with the 2FA change. An error rolls the whole
// change back and is reported as ErrCleanupFailed.
type CleanupFunc func(ctx context.Context, tx *store.Tx, userID int64) error

// Options configures a Service. Every field is optional.
type Options struct {
	// Now overrides the clock used for TOTP, challenge and enrollment expiry.
	Now func() time.Time
	// KeyPath overrides the auth.key path; default is <data.dir>/auth.key.
	KeyPath string
	// Limiter shares an existing rate limiter; default is a private limiter.
	Limiter *auth.Limiter
	// PasswordVerifier overrides the built-in Argon2id verifier.
	PasswordVerifier func(user *store.User, password string) bool
	// Logger receives operational errors such as decryption failures.
	Logger *slog.Logger
}

// Service owns the TOTP key and the enrollment, login and reset workflows.
type Service struct {
	st      *store.Store
	cfg     *config.Config
	key     []byte
	verify  func(*store.User, string) bool
	limiter *auth.Limiter
	now     func() time.Time
	log     *slog.Logger
}

// New loads or creates <data.dir>/auth.key. A missing key with existing
// user_totp rows is a startup error; a new key is generated only when no TOTP
// row exists.
func New(st *store.Store, cfg *config.Config, opts Options) (*Service, error) {
	if st == nil {
		return nil, errors.New("mfa: store is required")
	}
	if cfg == nil {
		return nil, errors.New("mfa: config is required")
	}

	now := opts.Now
	if now == nil {
		now = time.Now
	}
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	keyPath := opts.KeyPath
	if keyPath == "" {
		keyPath = filepath.Join(cfg.Data.Dir, "auth.key")
	}

	key, err := authkey.Load(keyPath)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("mfa: load auth key: %w", err)
		}
		hasRows, err := st.TOTP().HasAny(context.Background())
		if err != nil {
			return nil, fmt.Errorf("mfa: check existing totp rows: %w", err)
		}
		if hasRows {
			return nil, fmt.Errorf("%w (%s)", ErrAuthKeyMissing, keyPath)
		}
		key, err = authkey.LoadOrCreate(keyPath)
		if err != nil {
			return nil, fmt.Errorf("mfa: create auth key: %w", err)
		}
	}

	verify := opts.PasswordVerifier
	if verify == nil {
		hasher := auth.NewPasswordHasher(cfg.Security.Argon2)
		dummyHash, _ := hasher.Hash("mfa-dummy-password")
		verify = func(user *store.User, password string) bool {
			if user == nil || user.PasswordHash == "" {
				_ = hasher.Verify(password, dummyHash)
				return false
			}
			return hasher.Verify(password, user.PasswordHash)
		}
	}
	limiter := opts.Limiter
	if limiter == nil {
		limiter = auth.NewLimiter()
	}

	service := &Service{
		st:      st,
		cfg:     cfg,
		key:     key,
		verify:  verify,
		limiter: limiter,
		now:     now,
		log:     log,
	}
	if !cfg.Security.TOTP.Enabled {
		log.Warn("two-factor authentication is disabled; existing TOTP secrets are kept",
			slog.String("security", "security.totp.enabled=false"))
	}
	return service, nil
}

// Enabled reports whether the security.totp.enabled emergency switch is on.
func (s *Service) Enabled() bool { return s.cfg.Security.TOTP.Enabled }

// CanEnroll reports whether the user may start TOTP enrollment. Administrators
// are always allowed when the feature is enabled; other users follow
// security.totp.user_enrollment.
func (s *Service) CanEnroll(user *store.User) bool {
	if user == nil || !user.IsActive() || !s.Enabled() {
		return false
	}
	return user.IsAdmin() || s.cfg.Security.TOTP.UserEnrollment
}

// VerifyPassword checks a user's password with the configured verifier. It is
// exposed for privileged web flows such as administrator 2FA reset.
func (s *Service) VerifyPassword(user *store.User, password string) bool {
	if user == nil {
		return false
	}
	return s.verify(user, password)
}

// ChallengeTTL is the configured second-factor challenge lifetime.
func (s *Service) ChallengeTTL() time.Duration {
	minutes := s.cfg.Security.TOTP.ChallengeTTLMinutes
	if minutes <= 0 {
		minutes = 5
	}
	return time.Duration(minutes) * time.Minute
}

// Status returns the current 2FA state and remaining recovery-code count.
// A user without a row reports Enabled=false.
func (s *Service) Status(ctx context.Context, userID int64) (Status, error) {
	row, err := s.st.TOTP().GetByUser(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return Status{}, nil
		}
		return Status{}, err
	}
	remaining, err := s.st.TOTP().CountRemainingRecoveryCodes(ctx, userID)
	if err != nil {
		return Status{}, err
	}
	pending := row.ConfirmedAt == nil
	return Status{
		Enabled:                !pending,
		Pending:                pending,
		ConfirmedAt:            row.ConfirmedAt,
		RecoveryCodesRemaining: remaining,
	}, nil
}

// StartEnrollment validates the current password and stores a new pending
// secret, replacing any previous pending secret. The secret and otpauth URI are
// returned once and expire after PendingTTL.
func (s *Service) StartEnrollment(ctx context.Context, user *store.User, password string) (Enrollment, error) {
	if !s.Enabled() {
		return Enrollment{}, ErrDisabled
	}
	if user == nil || user.ID <= 0 || !user.IsActive() || !s.CanEnroll(user) {
		return Enrollment{}, ErrNotAllowed
	}

	limitKey := fmt.Sprintf("mfa:enroll:%d", user.ID)
	if allowed, retryAfter := s.limiter.Allow(limitKey, EnrollmentPerHour, time.Hour); !allowed {
		return Enrollment{}, &RateLimitError{RetryAfter: retryAfter}
	}
	if !s.verify(user, password) {
		return Enrollment{}, ErrInvalidPassword
	}

	existing, err := s.st.TOTP().GetByUser(ctx, user.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return Enrollment{}, err
	}
	if existing != nil && existing.Confirmed() {
		return Enrollment{}, ErrAlreadyEnabled
	}

	secret, err := totp.GenerateSecret()
	if err != nil {
		return Enrollment{}, err
	}
	uri, err := totp.URI(s.cfg.Security.TOTP.Issuer, user.Email, secret)
	if err != nil {
		return Enrollment{}, err
	}
	nonce, ciphertext, err := authkey.Encrypt(s.key, []byte(secret), authkey.AAD(currentKeyVersion, user.ID))
	if err != nil {
		return Enrollment{}, fmt.Errorf("mfa: encrypt pending secret: %w", err)
	}

	now := s.now()
	row := &store.UserTOTP{
		UserID:           user.ID,
		SecretCiphertext: ciphertext,
		SecretNonce:      nonce,
		KeyVersion:       currentKeyVersion,
		CreatedAt:        now.Unix(),
		UpdatedAt:        now.Unix(),
	}
	if err := s.st.TOTP().UpsertPending(ctx, row); err != nil {
		if errors.Is(err, store.ErrTOTPAlreadyConfirmed) {
			return Enrollment{}, ErrAlreadyEnabled
		}
		return Enrollment{}, err
	}
	return Enrollment{
		Secret:    secret,
		URI:       uri,
		ExpiresAt: now.Add(PendingTTL).Unix(),
	}, nil
}

// ConfirmEnrollment validates the pending secret with the submitted TOTP,
// activates the registration and returns ten recovery codes exactly once.
func (s *Service) ConfirmEnrollment(ctx context.Context, userID int64, code string) (RecoveryCodes, error) {
	if !s.Enabled() {
		return nil, ErrDisabled
	}
	user, err := s.st.Users().GetByID(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrNotEnrolled
		}
		return nil, err
	}
	if !user.IsActive() {
		return nil, ErrNotAllowed
	}
	row, err := s.st.TOTP().GetByUser(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrNotEnrolled
		}
		return nil, err
	}
	if row.Confirmed() {
		return nil, ErrAlreadyEnabled
	}

	now := s.now()
	if now.Sub(time.Unix(row.CreatedAt, 0)) >= PendingTTL {
		// Remove the expired pending secret. Recovery codes cannot exist here,
		// but DeleteByUser keeps the cleanup atomic.
		_ = s.st.TOTP().DeleteByUser(ctx, userID)
		return nil, &InvalidCodeError{Reason: ReasonCodeInvalid}
	}

	key, err := s.beginAttempt(ctx, userID)
	if err != nil {
		return nil, err
	}
	step, ok, err := s.validateTOTP(row, code)
	if err != nil {
		s.log.Error("mfa: pending TOTP validation failed",
			slog.Int64("user_id", userID), slog.Any("error", err))
		ok = false
	}
	if !ok {
		if rateErr := s.failAttempt(key); rateErr != nil {
			return nil, rateErr
		}
		return nil, &InvalidCodeError{Reason: ReasonCodeInvalid}
	}

	codes, err := authkey.NewRecoveryCodes(RecoveryCodeCount)
	if err != nil {
		return nil, fmt.Errorf("mfa: generate recovery codes: %w", err)
	}
	hashes := s.hashRecoveryCodes(userID, codes)

	err = s.st.InTx(ctx, func(tx *store.Tx) error {
		if err := tx.TOTP().Confirm(ctx, userID, now.Unix(), step); err != nil {
			if errors.Is(err, store.ErrTOTPAlreadyConfirmed) {
				return ErrAlreadyEnabled
			}
			if errors.Is(err, store.ErrNotFound) {
				return &InvalidCodeError{Reason: ReasonCodeInvalid}
			}
			return err
		}
		return tx.TOTP().CreateRecoveryCodes(ctx, userID, hashes, now.Unix())
	})
	if err != nil {
		var invalid *InvalidCodeError
		if errors.As(err, &invalid) {
			_ = s.failAttempt(key)
		}
		return nil, err
	}
	s.succeedAttempt(key)
	return RecoveryCodes(codes), nil
}

// Disable turns off TOTP after verifying the current password and a valid TOTP
// code. Recovery codes are not accepted. An optional cleanup (session and token
// revocation) runs in the same transaction; its failure rolls the disable back.
func (s *Service) Disable(ctx context.Context, user *store.User, password, code string, cleanup ...CleanupFunc) error {
	if !s.Enabled() {
		return ErrDisabled
	}
	if user == nil || user.ID <= 0 || !user.IsActive() {
		return ErrNotAllowed
	}
	if !s.verify(user, password) {
		return ErrInvalidPassword
	}
	row, err := s.st.TOTP().GetByUser(ctx, user.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrNotEnrolled
		}
		return err
	}
	if !row.Confirmed() {
		return ErrNotEnrolled
	}

	key, err := s.beginAttempt(ctx, user.ID)
	if err != nil {
		return err
	}
	now := s.now()
	step, ok, err := s.validateTOTP(row, code)
	if err != nil {
		s.log.Error("mfa: TOTP validation failed during disable",
			slog.Int64("user_id", user.ID), slog.Any("error", err))
		ok = false
	}
	if !ok {
		if rateErr := s.failAttempt(key); rateErr != nil {
			return rateErr
		}
		return invalidReason(step, ReasonCodeInvalid)
	}

	err = s.st.InTx(ctx, func(tx *store.Tx) error {
		updated, err := tx.TOTP().UpdateLastUsedStep(ctx, user.ID, step, now.Unix())
		if err != nil {
			return err
		}
		if !updated {
			return &InvalidCodeError{Reason: ReasonReplay}
		}
		if _, err := tx.TOTP().DeleteChallengesByUser(ctx, user.ID); err != nil {
			return err
		}
		if err := tx.TOTP().DeleteByUser(ctx, user.ID); err != nil {
			return err
		}
		return runCleanup(ctx, tx, user.ID, cleanup)
	})
	if err != nil {
		var invalid *InvalidCodeError
		if errors.As(err, &invalid) {
			_ = s.failAttempt(key)
		}
		return err
	}
	s.succeedAttempt(key)
	return nil
}

// RegenerateRecovery replaces all recovery codes after verifying the current
// password and a valid TOTP code. Recovery codes cannot perform this action.
func (s *Service) RegenerateRecovery(ctx context.Context, userID int64, password, code string) (RecoveryCodes, error) {
	if !s.Enabled() {
		return nil, ErrDisabled
	}
	user, err := s.st.Users().GetByID(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrNotEnrolled
		}
		return nil, err
	}
	if !user.IsActive() {
		return nil, ErrNotAllowed
	}
	if !s.verify(user, password) {
		return nil, ErrInvalidPassword
	}
	row, err := s.st.TOTP().GetByUser(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrNotEnrolled
		}
		return nil, err
	}
	if !row.Confirmed() {
		return nil, ErrNotEnrolled
	}

	key, err := s.beginAttempt(ctx, userID)
	if err != nil {
		return nil, err
	}
	now := s.now()
	step, ok, err := s.validateTOTP(row, code)
	if err != nil {
		s.log.Error("mfa: TOTP validation failed during recovery regeneration",
			slog.Int64("user_id", userID), slog.Any("error", err))
		ok = false
	}
	if !ok {
		if rateErr := s.failAttempt(key); rateErr != nil {
			return nil, rateErr
		}
		return nil, invalidReason(step, ReasonCodeInvalid)
	}

	codes, err := authkey.NewRecoveryCodes(RecoveryCodeCount)
	if err != nil {
		return nil, fmt.Errorf("mfa: generate recovery codes: %w", err)
	}
	hashes := s.hashRecoveryCodes(userID, codes)
	err = s.st.InTx(ctx, func(tx *store.Tx) error {
		updated, err := tx.TOTP().UpdateLastUsedStep(ctx, userID, step, now.Unix())
		if err != nil {
			return err
		}
		if !updated {
			return &InvalidCodeError{Reason: ReasonReplay}
		}
		return tx.TOTP().CreateRecoveryCodes(ctx, userID, hashes, now.Unix())
	})
	if err != nil {
		var invalid *InvalidCodeError
		if errors.As(err, &invalid) {
			_ = s.failAttempt(key)
		}
		return nil, err
	}
	s.succeedAttempt(key)
	return RecoveryCodes(codes), nil
}

// VerifyLogin validates a TOTP code or, when useRecovery is true, a one-time
// recovery code. TOTP success atomically advances last_used_step; a recovery
// code is consumed at most once. Failures use one unified error.
func (s *Service) VerifyLogin(ctx context.Context, userID int64, code string, useRecovery ...bool) (VerifyResult, error) {
	if !s.Enabled() {
		return VerifyResult{}, ErrDisabled
	}
	key, err := s.beginAttempt(ctx, userID)
	if err != nil {
		return VerifyResult{}, err
	}
	recovery := len(useRecovery) > 0 && useRecovery[0]
	result, err := s.verifyLoginCode(ctx, userID, code, recovery)
	if err != nil {
		if IsInvalidCode(err) {
			if rateErr := s.failAttempt(key); rateErr != nil {
				return VerifyResult{}, rateErr
			}
		}
		return VerifyResult{}, err
	}
	s.succeedAttempt(key)
	return result, nil
}

// CreateChallenge starts a short-lived second-factor challenge after the
// password stage. The raw token belongs in the __Host-jms_mfa cookie; the
// returned challenge holds the CSRF token and safe return path.
func (s *Service) CreateChallenge(ctx context.Context, userID int64, remember bool, returnTo string) (string, *store.MFAChallenge, error) {
	if !s.Enabled() {
		return "", nil, ErrDisabled
	}
	user, err := s.st.Users().GetByID(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", nil, ErrNotEnrolled
		}
		return "", nil, err
	}
	if !user.IsActive() {
		return "", nil, ErrUserInactive
	}
	row, err := s.st.TOTP().GetByUser(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", nil, ErrNotEnrolled
		}
		return "", nil, err
	}
	if !row.Confirmed() {
		return "", nil, ErrNotEnrolled
	}

	raw, err := auth.NewToken()
	if err != nil {
		return "", nil, fmt.Errorf("mfa: generate challenge token: %w", err)
	}
	csrf, err := auth.NewCSRFToken()
	if err != nil {
		return "", nil, fmt.Errorf("mfa: generate challenge csrf: %w", err)
	}
	now := s.now()
	challenge := &store.MFAChallenge{
		IDHash:    auth.HashToken(raw),
		UserID:    userID,
		CSRFToken: csrf,
		Remember:  remember,
		ReturnTo:  sanitizeReturnTo(returnTo),
		CreatedAt: now.Unix(),
		ExpiresAt: now.Add(s.ChallengeTTL()).Unix(),
	}
	if err := s.st.TOTP().CreateChallenge(ctx, challenge); err != nil {
		return "", nil, err
	}
	return raw, challenge, nil
}

// CancelChallenge deletes a challenge after the user cancels the second-factor
// step. Missing rows are ignored; the web layer writes auth.2fa.failed with
// reason "cancelled".
func (s *Service) CancelChallenge(ctx context.Context, raw string) error {
	if raw == "" {
		return nil
	}
	return s.st.TOTP().DeleteChallenge(ctx, auth.HashToken(raw))
}

// LoadChallenge resolves a cookie token. Expired or over-attempted challenges
// are deleted and reported as the unified invalid-code error.
func (s *Service) LoadChallenge(ctx context.Context, raw string) (*store.MFAChallenge, error) {
	if !s.Enabled() {
		return nil, ErrDisabled
	}
	if raw == "" {
		return nil, &InvalidCodeError{Reason: ReasonChallengeInvalid}
	}
	challenge, err := s.st.TOTP().GetChallenge(ctx, auth.HashToken(raw))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, &InvalidCodeError{Reason: ReasonChallengeInvalid}
		}
		return nil, err
	}
	if s.now().Unix() >= challenge.ExpiresAt {
		_ = s.st.TOTP().DeleteChallenge(ctx, challenge.IDHash)
		return nil, &InvalidCodeError{Reason: ReasonChallengeExpired}
	}
	if challenge.Attempts >= MaxChallengeAttempts {
		_ = s.st.TOTP().DeleteChallenge(ctx, challenge.IDHash)
		return nil, &InvalidCodeError{Reason: ReasonTooManyAttempts}
	}
	return challenge, nil
}

// AttemptChallenge verifies TOTP or a recovery code for a challenge. A fifth
// failure destroys the challenge; success consumes the challenge. The caller
// must validate the challenge CSRF token before calling.
func (s *Service) AttemptChallenge(ctx context.Context, raw, code string, useRecovery bool) (VerifyResult, error) {
	if !s.Enabled() {
		return VerifyResult{}, ErrDisabled
	}
	challenge, err := s.LoadChallenge(ctx, raw)
	if err != nil {
		return VerifyResult{}, err
	}
	key, err := s.beginAttempt(ctx, challenge.UserID)
	if err != nil {
		return VerifyResult{}, err
	}

	result, err := s.verifyLoginCode(ctx, challenge.UserID, code, useRecovery)
	if err != nil {
		if IsInvalidCode(err) {
			attempts, touchErr := s.st.TOTP().TouchChallengeAttempt(ctx, challenge.IDHash, s.now().Unix())
			if touchErr != nil {
				if errors.Is(touchErr, store.ErrNotFound) {
					return VerifyResult{}, &InvalidCodeError{Reason: ReasonChallengeInvalid}
				}
				return VerifyResult{}, touchErr
			}
			if attempts >= MaxChallengeAttempts {
				_ = s.st.TOTP().DeleteChallenge(ctx, challenge.IDHash)
			}
			if rateErr := s.failAttempt(key); rateErr != nil {
				return VerifyResult{}, rateErr
			}
			return VerifyResult{}, err
		}
		if errors.Is(err, ErrNotEnrolled) || errors.Is(err, ErrUserInactive) {
			_ = s.st.TOTP().DeleteChallenge(ctx, challenge.IDHash)
			if rateErr := s.failAttempt(key); rateErr != nil {
				return VerifyResult{}, rateErr
			}
			return VerifyResult{}, &InvalidCodeError{Reason: ReasonCodeInvalid}
		}
		return VerifyResult{}, err
	}

	consumed, err := s.st.TOTP().ConsumeChallenge(ctx, challenge.IDHash)
	if err != nil {
		return VerifyResult{}, err
	}
	if !consumed {
		return VerifyResult{}, &InvalidCodeError{Reason: ReasonChallengeInvalid}
	}
	s.succeedAttempt(key)
	return result, nil
}

// AdminReset removes the target user's TOTP registration, recovery codes and
// pending challenges. The administrator must not be the target. The web layer
// verifies the administrator's password and CSRF, supplies the session/token
// revocation as cleanup, queues the security notice and writes the
// admin.2fa.reset audit entry.
func (s *Service) AdminReset(ctx context.Context, admin *store.User, targetID int64) error {
	_, err := s.AdminResetWithInfo(ctx, admin, targetID)
	return err
}

// AdminResetWithInfo is AdminReset plus the facts needed for audit and mail.
// An optional cleanup runs inside the reset transaction; its failure rolls the
// reset back and is reported as ErrCleanupFailed.
func (s *Service) AdminResetWithInfo(ctx context.Context, admin *store.User, targetID int64, cleanup ...CleanupFunc) (AdminResetResult, error) {
	if admin == nil || !admin.IsAdmin() || !admin.IsActive() {
		return AdminResetResult{}, ErrNotAllowed
	}
	if admin.ID == targetID {
		return AdminResetResult{}, ErrAdminSelfReset
	}
	if _, err := s.st.Users().GetByID(ctx, targetID); err != nil {
		return AdminResetResult{}, err
	}

	var info AdminResetResult
	err := s.st.InTx(ctx, func(tx *store.Tx) error {
		row, err := tx.TOTP().GetByUser(ctx, targetID)
		switch {
		case err == nil:
			info.HadTOTP = row.Confirmed()
			info.HadPending = !row.Confirmed()
		case errors.Is(err, store.ErrNotFound):
			// No registration; deleting is still idempotent.
		default:
			return err
		}
		codes, err := tx.TOTP().ListRecoveryCodes(ctx, targetID)
		if err != nil {
			return err
		}
		info.RecoveryCodesDeleted = len(codes)
		if _, err := tx.TOTP().DeleteChallengesByUser(ctx, targetID); err != nil {
			return err
		}
		if err := tx.TOTP().DeleteByUser(ctx, targetID); err != nil {
			return err
		}
		return runCleanup(ctx, tx, targetID, cleanup)
	})
	if err != nil {
		return AdminResetResult{}, err
	}
	info.TargetID = targetID
	return info, nil
}

// runCleanup executes the optional web-layer cleanup inside the caller's
// transaction. The wrapped error keeps ErrCleanupFailed matchable without
// exposing the cleanup cause in the user-facing message.
func runCleanup(ctx context.Context, tx *store.Tx, userID int64, cleanup []CleanupFunc) error {
	for _, fn := range cleanup {
		if fn == nil {
			continue
		}
		if err := fn(ctx, tx, userID); err != nil {
			return fmt.Errorf("%w: %v", ErrCleanupFailed, err)
		}
	}
	return nil
}

// verifyLoginCode performs the actual verification without rate limiting so
// VerifyLogin and AttemptChallenge can apply one shared budget.
func (s *Service) verifyLoginCode(ctx context.Context, userID int64, code string, useRecovery bool) (VerifyResult, error) {
	user, err := s.st.Users().GetByID(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return VerifyResult{}, ErrNotEnrolled
		}
		return VerifyResult{}, fmt.Errorf("mfa: load user: %w", err)
	}
	if !user.IsActive() {
		return VerifyResult{}, ErrUserInactive
	}
	row, err := s.st.TOTP().GetByUser(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return VerifyResult{}, ErrNotEnrolled
		}
		return VerifyResult{}, fmt.Errorf("mfa: load totp row: %w", err)
	}
	if !row.Confirmed() {
		return VerifyResult{}, ErrNotEnrolled
	}

	now := s.now()
	if useRecovery {
		return s.verifyRecoveryCode(ctx, userID, code, now)
	}

	step, ok, err := s.validateTOTP(row, code)
	if err != nil {
		s.log.Error("mfa: TOTP validation failed",
			slog.Int64("user_id", userID), slog.Any("error", err))
		return VerifyResult{}, &InvalidCodeError{Reason: ReasonCodeInvalid}
	}
	if !ok {
		return VerifyResult{}, invalidReason(step, ReasonCodeInvalid)
	}

	updated, err := s.st.TOTP().UpdateLastUsedStep(ctx, userID, step, now.Unix())
	if err != nil {
		return VerifyResult{}, fmt.Errorf("mfa: update last used step: %w", err)
	}
	if !updated {
		return VerifyResult{}, &InvalidCodeError{Reason: ReasonReplay}
	}
	return VerifyResult{
		UserID:    userID,
		Remaining: s.remainingRecoveryCodes(ctx, userID),
		Step:      step,
		DriftStep: step - totp.Step(now),
	}, nil
}

func (s *Service) verifyRecoveryCode(ctx context.Context, userID int64, code string, now time.Time) (VerifyResult, error) {
	normalized := authkey.NormalizeRecoveryCode(code)
	if len(normalized) != authkey.RecoveryCodeLength {
		return VerifyResult{}, &InvalidCodeError{Reason: ReasonRecoveryInvalid}
	}
	codes, err := s.st.TOTP().ListRecoveryCodes(ctx, userID)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("mfa: list recovery codes: %w", err)
	}
	submitted := authkey.HashRecoveryCode(s.key, userID, normalized)
	var matched []byte
	for _, stored := range codes {
		if stored.ConsumedAt != nil {
			continue
		}
		if authkey.EqualRecoveryHash(stored.CodeHash, submitted) {
			matched = stored.CodeHash
		}
	}
	if matched == nil {
		return VerifyResult{}, &InvalidCodeError{Reason: ReasonRecoveryInvalid}
	}
	consumed, err := s.st.TOTP().ConsumeRecoveryCode(ctx, userID, matched, now.Unix())
	if err != nil {
		return VerifyResult{}, fmt.Errorf("mfa: consume recovery code: %w", err)
	}
	if !consumed {
		return VerifyResult{}, &InvalidCodeError{Reason: ReasonRecoveryInvalid}
	}
	return VerifyResult{
		UserID:       userID,
		UsedRecovery: true,
		Remaining:    s.remainingRecoveryCodes(ctx, userID),
	}, nil
}

// remainingRecoveryCodes is advisory: once a code has been consumed, a count
// failure must not turn a successful login into an error.
func (s *Service) remainingRecoveryCodes(ctx context.Context, userID int64) int {
	remaining, err := s.st.TOTP().CountRemainingRecoveryCodes(ctx, userID)
	if err != nil {
		s.log.Error("mfa: count recovery codes",
			slog.Int64("user_id", userID), slog.Any("error", err))
		return 0
	}
	return remaining
}

func (s *Service) validateTOTP(row *store.UserTOTP, code string) (int64, bool, error) {
	secret, err := s.decryptSecret(row)
	if err != nil {
		return 0, false, err
	}
	return totp.Validate(secret, code, s.now(), row.LastUsedStep)
}

func (s *Service) decryptSecret(row *store.UserTOTP) (string, error) {
	plaintext, err := authkey.Decrypt(
		s.key, row.SecretNonce, row.SecretCiphertext,
		authkey.AAD(row.KeyVersion, row.UserID))
	if err != nil {
		return "", fmt.Errorf("%w: %v", errSecretUnavailable, err)
	}
	if len(plaintext) == 0 {
		return "", errSecretUnavailable
	}
	return string(plaintext), nil
}

func (s *Service) hashRecoveryCodes(userID int64, codes []string) [][]byte {
	hashes := make([][]byte, 0, len(codes))
	for _, code := range codes {
		hashes = append(hashes, authkey.HashRecoveryCode(s.key, userID, code))
	}
	return hashes
}

func invalidReason(step int64, fallback string) error {
	reason := fallback
	if step > 0 {
		reason = ReasonReplay
	}
	return &InvalidCodeError{Reason: reason}
}

// beginAttempt checks the temporary lock and the per-user+IP per-minute budget.
// Use WithClientIP so the web layer can include the request IP in the key.
func (s *Service) beginAttempt(ctx context.Context, userID int64) (string, error) {
	key := attemptKey(ctx, userID)
	if locked, retryAfter := s.limiter.Locked(key); locked {
		return key, &RateLimitError{RetryAfter: retryAfter}
	}
	allowed, retryAfter := s.limiter.Allow(key, s.perMinute(), time.Minute)
	if !allowed {
		return key, &RateLimitError{RetryAfter: retryAfter}
	}
	return key, nil
}

func (s *Service) failAttempt(key string) error {
	locked, retryAfter := s.limiter.RecordFailure(
		key, s.lockAfter(), time.Duration(s.lockMinutes())*time.Minute)
	if locked {
		return &RateLimitError{RetryAfter: retryAfter}
	}
	return nil
}

func (s *Service) succeedAttempt(key string) { s.limiter.Reset(key) }

func (s *Service) perMinute() int {
	if value := s.cfg.Security.TOTP.PerMinute; value > 0 {
		return value
	}
	return defaultPerMinute
}

func (s *Service) lockAfter() int {
	if value := s.cfg.Security.TOTP.LockAfter; value > 0 {
		return value
	}
	return defaultLockAfter
}

func (s *Service) lockMinutes() int {
	if value := s.cfg.Security.TOTP.LockMinutes; value > 0 {
		return value
	}
	return defaultLockMins
}

type clientIPKey struct{}

// WithClientIP attaches the request IP to a context so second-factor limits are
// keyed by user + IP. The service never logs the IP.
func WithClientIP(ctx context.Context, ip string) context.Context {
	return context.WithValue(ctx, clientIPKey{}, strings.TrimSpace(ip))
}

// ClientIPFromContext returns the IP attached by WithClientIP, or "".
func ClientIPFromContext(ctx context.Context) string {
	value, _ := ctx.Value(clientIPKey{}).(string)
	return value
}

func attemptKey(ctx context.Context, userID int64) string {
	if ip := ClientIPFromContext(ctx); ip != "" {
		return fmt.Sprintf("mfa:attempt:%d:%s", userID, ip)
	}
	return fmt.Sprintf("mfa:attempt:%d", userID)
}

// sanitizeReturnTo keeps only local absolute paths. The web layer still owns
// the final redirect decision.
func sanitizeReturnTo(returnTo string) string {
	value := strings.TrimSpace(returnTo)
	if value == "" || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") {
		return ""
	}
	if strings.ContainsAny(value, "\\\r\n") {
		return ""
	}
	return value
}
