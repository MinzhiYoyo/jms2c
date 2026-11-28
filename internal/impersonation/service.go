// Package impersonation implements independent, read-only, short-lived
//
// The service owns session creation, validation, replacement and ending. It
// returns everything the web layer needs to set or clear the impersonation
// cookie and to write admin.impersonate.* audit rows. Cookie names and
// attributes, CSRF middleware, route permissions and audit writes stay in the
// web layer.
//
// Security invariants enforced here:
//   - only an active administrator may start a session;
//   - the target must be a live, active, non-deleted regular user;
//   - the raw token is returned once and only its SHA-256 is stored;
//   - the session is bound to the administrator session hash that started it;
//   - expiry is fixed at created_at + ttl and never slides;
//   - at most one active session exists per administrator (replaced on start);
//   - ending is idempotent and only one caller observes the transition.
package impersonation

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"time"

	"jms2c/internal/auth"
	"jms2c/internal/config"
	"jms2c/internal/store"
)

// End reasons written to impersonation_sessions.end_reason
const (
	EndReasonManual         = "manual"
	EndReasonExpired        = "expired"
	EndReasonReplaced       = "replaced"
	EndReasonTargetInactive = "target_inactive"
	EndReasonAdminInactive  = "admin_inactive"
	EndReasonSessionRevoked = "session_revoked"
)

const (
	defaultTTLMinutes   = 15
	defaultStartPerHour = 10
)

// Errors returned by the service. The web layer maps them to HTTP status
// codes and audit reasons; errors.Is works for wrapped values such as
// RateLimitError.
var (
	ErrDisabled        = errors.New("impersonation is disabled")
	ErrNotAdmin        = errors.New("actor is not an active administrator")
	ErrNoAdminSession  = errors.New("administrator session is required")
	ErrSelf            = errors.New("cannot impersonate yourself")
	ErrTargetNotFound  = errors.New("target user not found")
	ErrTargetIsAdmin   = errors.New("target user is an administrator")
	ErrTargetInactive  = errors.New("target user is not active")
	ErrConfirmRequired = errors.New("explicit confirmation is required")
	ErrReasonRequired  = errors.New("reason is required")
	ErrReasonTooLong   = errors.New("reason is too long")
	ErrRateLimited     = errors.New("impersonation start rate limit exceeded")
	ErrNoSession       = errors.New("no active impersonation session")
	ErrExpired         = errors.New("impersonation session expired")
	ErrSessionRevoked  = errors.New("impersonation session revoked")
	ErrAdminInactive   = errors.New("administrator is no longer active")
	ErrCSRF            = errors.New("invalid impersonation csrf token")
)

// RateLimitError reports how long the caller should wait before another start
// attempt. errors.Is(err, ErrRateLimited) is true.
type RateLimitError struct {
	RetryAfter time.Duration
}

func (e *RateLimitError) Error() string {
	retry := e.RetryAfter.Round(time.Second)
	if retry < 0 {
		retry = 0
	}
	return fmt.Sprintf("%s (retry after %s)", ErrRateLimited.Error(), retry)
}

func (e *RateLimitError) Unwrap() error { return ErrRateLimited }

// Options injects deterministic dependencies. Zero values use production
// defaults: the system clock, crypto/rand and a fresh auth.Limiter.
type Options struct {
	Now     func() int64
	Limiter *auth.Limiter
	Rand    io.Reader
}

// Service starts, validates and ends impersonation sessions.
type Service struct {
	st      *store.Store
	imp     config.ImpersonationConfig
	log     *slog.Logger
	now     func() int64
	limiter *auth.Limiter
	rand    io.Reader
}

// StartResult is the one-time result of a successful start. Token is the raw
// cookie value and is never persisted; Session.TokenHash is what the database
// stores. Replaced is non-nil when an older active session was ended with
// end_reason=replaced and should get its own admin.impersonate.end audit row.
type StartResult struct {
	Token            string
	Session          *store.ImpersonationSession
	Admin            *store.User
	Target           *store.User
	RemainingSeconds int64
	Replaced         *store.ImpersonationSession
}

// Active is a validated impersonation context. On Load failures that end the
// session, Active is still returned with Session (already marked ended) so the
// web layer can write the matching admin.impersonate.end audit row.
type Active struct {
	Session *store.ImpersonationSession
	Admin   *store.User
	Target  *store.User
}

// Remaining returns the seconds left on the active session.
func (a *Active) Remaining(now int64) int64 {
	if a == nil {
		return 0
	}
	return Remaining(a.Session, now)
}

// StopResult describes a stop attempt. Ended is true only for the caller that
// changed ended_at from NULL to a value; concurrent or repeated stops return
// Ended=false with the stored EndReason, so only one audit row is written.
type StopResult struct {
	Session   *store.ImpersonationSession
	Ended     bool
	EndReason string
}

// New returns a Service with production defaults.
func New(st *store.Store, cfg *config.Config, log *slog.Logger) *Service {
	return NewWithOptions(st, cfg, log, Options{})
}

// NewWithOptions returns a Service with injected clock, limiter or randomness.
func NewWithOptions(st *store.Store, cfg *config.Config, log *slog.Logger, opts Options) *Service {
	var imp config.ImpersonationConfig
	if cfg != nil {
		imp = cfg.Security.Impersonation
	}
	s := &Service{
		st:      st,
		imp:     imp,
		log:     log,
		now:     opts.Now,
		limiter: opts.Limiter,
		rand:    opts.Rand,
	}
	if s.now == nil {
		s.now = func() int64 { return time.Now().Unix() }
	}
	if s.limiter == nil {
		s.limiter = auth.NewLimiter()
	}
	if s.rand == nil {
		s.rand = rand.Reader
	}
	return s
}

// Enabled reports whether new sessions may start.
func (s *Service) Enabled() bool { return s.imp.Enabled }

// TTLSeconds is the fixed lifetime of a new session in seconds.
func (s *Service) TTLSeconds() int64 {
	minutes := s.imp.TTLMinutes
	if minutes <= 0 {
		minutes = defaultTTLMinutes
	}
	return int64(minutes) * 60
}

// Start creates a new read-only impersonation session for admin. admin and
// adminSessionHash come from the administrator's own session middleware.
// confirm must be true; reason is optional unless require_reason is set.
//
// A previous active session of the same administrator is ended with
// end_reason=replaced inside the same transaction, then the new row is
// inserted. The rate limiter counts successful validations only: rejected
// starts do not consume an attempt.
func (s *Service) Start(ctx context.Context, admin *store.User, adminSessionHash []byte, targetID int64, reason string, confirm bool) (StartResult, error) {
	var zero StartResult
	if !s.imp.Enabled {
		return zero, ErrDisabled
	}
	if admin == nil || !admin.IsActive() || !admin.IsAdmin() {
		return zero, ErrNotAdmin
	}
	if len(adminSessionHash) == 0 {
		return zero, ErrNoAdminSession
	}
	if targetID == admin.ID {
		return zero, ErrSelf
	}

	target, err := s.st.Users().GetByIDAny(ctx, targetID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return zero, ErrTargetNotFound
		}
		return zero, err
	}
	if err := validateTarget(admin.ID, target); err != nil {
		return zero, err
	}

	if !confirm {
		return zero, ErrConfirmRequired
	}
	reasonText, err := NormalizeReason(reason)
	if err != nil {
		return zero, err
	}
	if s.imp.RequireReason && reasonText == "" {
		return zero, ErrReasonRequired
	}

	limit := s.imp.StartPerHour
	if limit <= 0 {
		limit = defaultStartPerHour
	}
	if allowed, retry := s.limiter.Allow(startLimiterKey(admin.ID), limit, time.Hour); !allowed {
		return zero, &RateLimitError{RetryAfter: retry}
	}

	ttl := s.TTLSeconds()
	now := s.now()
	token, err := randomToken(s.rand)
	if err != nil {
		return zero, fmt.Errorf("generate impersonation token: %w", err)
	}
	csrf, err := randomToken(s.rand)
	if err != nil {
		return zero, fmt.Errorf("generate impersonation csrf token: %w", err)
	}
	tokenHash := auth.HashToken(token)

	// A unique-index violation can only happen if another process inserted an
	// active row after we ended the previous one. Retrying observes that row and
	// replaces it instead of failing the request.
	const maxAttempts = 3
	var result StartResult
	for attempt := 0; attempt < maxAttempts; attempt++ {
		result, err = s.startInTx(ctx, admin.ID, adminSessionHash, targetID, reasonText, token, tokenHash, csrf, now, ttl)
		if err == nil || !store.IsUniqueViolation(err) {
			break
		}
	}
	if err != nil {
		return zero, err
	}
	return result, nil
}

func (s *Service) startInTx(
	ctx context.Context,
	adminID int64,
	adminSessionHash []byte,
	targetID int64,
	reason, token string,
	tokenHash []byte,
	csrf string,
	now, ttl int64,
) (StartResult, error) {
	var result StartResult
	err := s.st.InTxImmediate(ctx, func(tx *store.Tx) error {
		actor, err := tx.Users().GetByIDAny(ctx, adminID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return ErrNotAdmin
			}
			return err
		}
		if !actor.IsActive() || !actor.IsAdmin() {
			return ErrNotAdmin
		}

		target, err := tx.Users().GetByIDAny(ctx, targetID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return ErrTargetNotFound
			}
			return err
		}
		if err := validateTarget(actor.ID, target); err != nil {
			return err
		}

		var replaced *store.ImpersonationSession
		previous, err := tx.Impersonation().GetActiveByAdmin(ctx, actor.ID)
		switch {
		case err == nil:
			ended, endErr := tx.Impersonation().End(ctx, previous.ID, EndReasonReplaced, now)
			if endErr != nil {
				return endErr
			}
			if ended {
				endedAt := now
				previous.EndedAt = &endedAt
				previous.EndReason = EndReasonReplaced
				replaced = previous
			}
		case errors.Is(err, store.ErrNotFound):
			// No active session to replace.
		default:
			return err
		}

		sess := &store.ImpersonationSession{
			TokenHash:        tokenHash,
			AdminID:          actor.ID,
			TargetUserID:     target.ID,
			AdminSessionHash: append([]byte(nil), adminSessionHash...),
			CSRFToken:        csrf,
			Reason:           reason,
			CreatedAt:        now,
			ExpiresAt:        now + ttl,
			LastSeenAt:       now,
		}
		if err := tx.Impersonation().Create(ctx, sess); err != nil {
			return err
		}

		result = StartResult{
			Token:            token,
			Session:          sess,
			Admin:            actor,
			Target:           target,
			RemainingSeconds: ttl,
			Replaced:         replaced,
		}
		return nil
	})
	return result, err
}

// Load validates the impersonation cookie against the administrator session
// hash. A missing or already-ended token returns ErrNoSession. Expired,
// revoked, administrator-inactive and target-inactive sessions are ended here
// with the matching end_reason, and the returned Active carries the updated
// row for audit.
//
// last_seen_at is written at most once per TouchIntervalSeconds; expires_at is
// never extended.
func (s *Service) Load(ctx context.Context, rawToken string, adminSessionHash []byte, now int64) (*Active, error) {
	if rawToken == "" {
		return nil, ErrNoSession
	}
	sess, err := s.st.Impersonation().GetActiveByTokenHash(ctx, auth.HashToken(rawToken))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrNoSession
		}
		return nil, err
	}
	active := &Active{Session: sess}

	if sess.ExpiresAt <= now {
		s.endSession(ctx, sess, EndReasonExpired, now)
		return active, ErrExpired
	}
	if !adminSessionMatches(sess.AdminSessionHash, adminSessionHash) {
		s.endSession(ctx, sess, EndReasonSessionRevoked, now)
		return active, ErrSessionRevoked
	}

	admin, err := s.st.Users().GetByIDAny(ctx, sess.AdminID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.endSession(ctx, sess, EndReasonAdminInactive, now)
			return active, ErrAdminInactive
		}
		return active, err
	}
	active.Admin = admin
	if !admin.IsActive() || !admin.IsAdmin() {
		s.endSession(ctx, sess, EndReasonAdminInactive, now)
		return active, ErrAdminInactive
	}

	target, err := s.st.Users().GetByIDAny(ctx, sess.TargetUserID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.endSession(ctx, sess, EndReasonTargetInactive, now)
			return active, ErrTargetInactive
		}
		return active, err
	}
	active.Target = target
	if !isActiveUser(target) {
		s.endSession(ctx, sess, EndReasonTargetInactive, now)
		return active, ErrTargetInactive
	}

	if now-sess.LastSeenAt >= TouchIntervalSeconds {
		if err := s.st.Impersonation().TouchLastSeen(ctx, sess.ID, now); err != nil {
			return active, err
		}
		sess.LastSeenAt = now
	}
	return active, nil
}

// Stop ends the session after validating its own CSRF token. It is idempotent:
// stopping an already-ended token returns Ended=false and the stored reason
// without an error. An expired session is ended with end_reason=expired and
// returns ErrExpired.
func (s *Service) Stop(ctx context.Context, rawToken, csrf string, now int64) (StopResult, error) {
	if rawToken == "" {
		return StopResult{}, ErrNoSession
	}
	tokenHash := auth.HashToken(rawToken)
	sess, err := s.st.Impersonation().GetByTokenHash(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return StopResult{}, ErrNoSession
		}
		return StopResult{}, err
	}
	result := StopResult{Session: sess, EndReason: sess.EndReason}

	if !auth.ValidateCSRF(sess.CSRFToken, csrf) {
		return StopResult{}, ErrCSRF
	}
	if sess.EndedAt != nil {
		return result, nil
	}
	if sess.ExpiresAt <= now {
		changed := s.endSession(ctx, sess, EndReasonExpired, now)
		result.Session = sess
		result.Ended = changed
		result.EndReason = EndReasonExpired
		if !changed {
			// Another caller ended the row first; this call performed no change.
			return s.refreshStopResult(ctx, tokenHash, result), nil
		}
		return result, ErrExpired
	}

	changed, err := s.st.Impersonation().End(ctx, sess.ID, EndReasonManual, now)
	if err != nil {
		return StopResult{}, err
	}
	if changed {
		endedAt := now
		sess.EndedAt = &endedAt
		sess.EndReason = EndReasonManual
		result.Ended = true
		result.EndReason = EndReasonManual
		return result, nil
	}
	return s.refreshStopResult(ctx, tokenHash, result), nil
}

// refreshStopResult reloads a session that another caller ended concurrently so
// the caller can report the actual end_reason. It keeps Ended=false because
// this call did not perform the transition.
func (s *Service) refreshStopResult(ctx context.Context, tokenHash []byte, result StopResult) StopResult {
	current, err := s.st.Impersonation().GetByTokenHash(ctx, tokenHash)
	if err != nil {
		return result
	}
	result.Session = current
	result.EndReason = current.EndReason
	return result
}

// EndExpired ends active rows whose expires_at is at or before now. The caller
// runs it on startup and writes one system admin.impersonate.end audit row per
// returned session (end_reason=expired).
func (s *Service) EndExpired(ctx context.Context, now int64) ([]store.ImpersonationSession, error) {
	return s.st.Impersonation().EndExpired(ctx, now)
}

// DenialReason maps a start error to the audit reason vocabulary in
// denial (rate limits only produce access-log entries) or is an internal error.
func DenialReason(err error) string {
	switch {
	case errors.Is(err, ErrDisabled):
		return "feature_disabled"
	case errors.Is(err, ErrTargetNotFound):
		return "target_not_found"
	case errors.Is(err, ErrTargetIsAdmin):
		return "target_is_admin"
	case errors.Is(err, ErrSelf):
		return "self"
	case errors.Is(err, ErrTargetInactive):
		return "target_inactive"
	case errors.Is(err, ErrConfirmRequired):
		return "confirm_missing"
	case errors.Is(err, ErrReasonRequired):
		return "reason_required"
	case errors.Is(err, ErrReasonTooLong):
		return "reason_too_long"
	case errors.Is(err, ErrCSRF):
		return "csrf"
	case errors.Is(err, ErrRateLimited):
		return ""
	default:
		return ""
	}
}

func (s *Service) endSession(ctx context.Context, sess *store.ImpersonationSession, reason string, now int64) bool {
	changed, err := s.st.Impersonation().End(ctx, sess.ID, reason, now)
	if err != nil {
		s.warn("end impersonation session failed",
			"session_id", sess.ID, "end_reason", reason, "error", err)
		return false
	}
	if changed {
		endedAt := now
		sess.EndedAt = &endedAt
		sess.EndReason = reason
	}
	return changed
}

func (s *Service) warn(msg string, args ...any) {
	if s.log != nil {
		s.log.Warn(msg, args...)
	}
}

func validateTarget(adminID int64, target *store.User) error {
	if target == nil || target.DeletedAt != nil {
		return ErrTargetNotFound
	}
	if target.ID == adminID {
		return ErrSelf
	}
	if target.Role == "admin" {
		return ErrTargetIsAdmin
	}
	if target.Role != "user" || !isActiveUser(target) {
		return ErrTargetInactive
	}
	return nil
}

func isActiveUser(u *store.User) bool {
	return u != nil && u.DeletedAt == nil && u.IsActive() && u.Role == "user"
}

// adminSessionMatches compares the stored hash with the current administrator
// session hash in constant time. Different lengths never match.
func adminSessionMatches(stored, current []byte) bool {
	if len(stored) == 0 || len(stored) != len(current) {
		return false
	}
	return subtle.ConstantTimeCompare(stored, current) == 1
}

func randomToken(r io.Reader) (string, error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func startLimiterKey(adminID int64) string {
	return "impersonation:start:" + strconv.FormatInt(adminID, 10)
}
