package web

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"jms2c/internal/audit"
	"jms2c/internal/auth"
	"jms2c/internal/store"
)

// ---------------------------------------------------------------------------
// Public handlers
// ---------------------------------------------------------------------------

// handleLoginLegacy is the pre-R3 login flow with remember-me, MFA and OIDC.
// It is kept only so the legacy handlers continue to compile; the R3 mux uses
// handleLogin in handlers_r3.go.
func (s *Server) handleLoginLegacy(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		next := normalizeNextParam(r.URL.Query().Get("next"))
		s.render(w, r, "jms_login.html", map[string]any{
			"Title":         "登录",
			"Next":          next,
			"Message":       r.URL.Query().Get("message"),
			"AuthPage":      true,
			"OIDCProviders": s.loginOIDCProviders(next),
		})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.csrfValid(r) {
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid form")
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.PostFormValue("email")))
	if len(email) > maxEmailLen {
		// Reject before the email reaches a rate-limit key or an audit target.
		s.renderError(w, r, http.StatusBadRequest, "Invalid form")
		return
	}
	password := r.PostFormValue("password")
	remember := r.PostFormValue("remember") == "on"
	nextParam := normalizeNextParam(r.PostFormValue("next"))

	rawIP := s.deps.Audit.ClientIP(r)
	ipHash := s.deps.Audit.HashIP(rawIP)

	// The raw email must never be an in-memory limiter key.
	limitKey := "login:" + rawIP + ":" + auth.HashKey(email)
	allowed, retryAfter := s.limiter.Allow(limitKey, s.deps.Config.Security.Login.PerMinute, time.Minute)
	if !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
		s.renderError(w, r, http.StatusTooManyRequests, "请求过于频繁，请稍后重试")
		return
	}

	user, err := s.deps.Store.Users().GetByEmail(r.Context(), email)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			_ = s.deps.Auth.Authenticate(nil, password)
			s.passwordFailure(w, r, limitKey, email, false, "unknown_user")
		} else {
			s.deps.Log.Error("login db error", slog.Any("error", err))
			s.passwordFailure(w, r, limitKey, email, false, "lookup_error")
		}
		return
	}
	if user == nil || !user.IsActive() {
		_ = s.deps.Auth.Authenticate(nil, password)
		if user == nil {
			s.passwordFailure(w, r, limitKey, email, false, "unknown_user")
		} else {
			s.passwordFailure(w, r, limitKey, email, true, "inactive")
		}
		return
	}

	if !s.deps.Auth.Authenticate(user, password) {
		s.passwordFailure(w, r, limitKey, email, true, "password")
		return
	}

	// Success
	s.limiter.Reset(limitKey)
	ctx := r.Context()
	if svc := s.mfaService(); svc != nil && svc.Enabled() {
		status, err := svc.Status(ctx, user.ID)
		if err != nil {
			s.deps.Log.Error("load mfa status at login", slog.Any("error", err))
			s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		if status.Enabled {
			if s.startMFAChallenge(w, r, user, remember, nextParam) {
				return
			}
		}
	}
	_ = s.deps.Store.Users().TouchLogin(ctx, user.ID)
	_ = s.sessions.Destroy(ctx, s.sessionFromCookie(r))
	raw, sess, err := s.sessions.Create(ctx, user.ID, remember, ipHash, r.UserAgent())
	if err != nil {
		s.deps.Log.Error("create session", slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	s.sessions.WriteCookie(w, raw, remember, sess.ExpiresAt)
	if entry := audit.EntryFromContext(ctx); entry != nil {
		setAuditActor(entry, user)
		entry.SetType(audit.TypeAuthLogin).
			SetTarget("user", strconv.FormatInt(user.ID, 10), user.Email).
			SetResult(audit.ResultOK).
			SetBusiness("remember", remember)
	}

	next := s.safeNext(nextParam, user)
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) passwordFailure(w http.ResponseWriter, r *http.Request, limitKey, email string, userExists bool, stage string) {
	_, retryAfter := s.limiter.RecordFailure(limitKey,
		s.deps.Config.Security.Login.LockAfter,
		time.Duration(s.deps.Config.Security.Login.LockMinutes)*time.Minute)
	if retryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
		s.renderError(w, r, http.StatusTooManyRequests, "请求过于频繁，请稍后重试")
		return
	}
	// Log failed attempt without password.
	if entry := audit.EntryFromContext(r.Context()); entry != nil {
		result := audit.ResultDenied
		if stage == "lookup_error" {
			result = audit.ResultFailed
		}
		setAuditActor(entry, nil)
		entry.SetType(audit.TypeAuthLoginFailed).
			SetTarget("email", email, email).
			SetResult(result).
			SetReason(stage).
			SetBusiness("user_exists", userExists).
			SetBusiness("stage", stage)
	}
	s.render(w, r, "jms_login.html", map[string]any{
		"Title":         "登录",
		"Error":         "邮箱或密码错误",
		"Next":          normalizeNextParam(r.PostFormValue("next")),
		"AuthPage":      true,
		"OIDCProviders": s.loginOIDCProviders(normalizeNextParam(r.PostFormValue("next"))),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.csrfValid(r) {
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	user := s.sessionUser(r)
	if user != nil {
		if entry := audit.EntryFromContext(r.Context()); entry != nil {
			setAuditActor(entry, user)
			entry.SetType(audit.TypeAuthLogout).
				SetTarget("user", strconv.FormatInt(user.ID, 10), user.Email).
				SetResult(audit.ResultOK)
		}
	}
	_ = s.sessions.Destroy(r.Context(), s.sessionFromCookie(r))
	s.sessions.ClearCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) handleForgot(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.render(w, r, "forgot.html", nil)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.csrfValid(r) {
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid form")
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.PostFormValue("email")))

	rawIP := s.deps.Audit.ClientIP(r)
	ipKey := rawIP + ":forgot"
	allowed, retryAfter := s.limiter.Allow(ipKey, s.deps.Config.Security.Forgot.PerIPPerHour, time.Hour)
	if !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
		s.renderError(w, r, http.StatusTooManyRequests, "请求过于频繁，请稍后重试")
		return
	}
	if len(email) > maxEmailLen {
		// Keep the response identical to an unknown address: never reveal that
		// the submitted value was rejected, and never hash or audit it.
		s.render(w, r, "forgot.html", map[string]any{"Message": "如果该邮箱存在，我们已发送重置邮件"})
		return
	}
	// The raw email must never be an in-memory limiter key.
	emailKey := "forgot:" + auth.HashKey(email)
	allowed, retryAfter = s.limiter.Allow(emailKey, s.deps.Config.Security.Forgot.PerEmailPerHour, time.Hour)
	if !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
		s.renderError(w, r, http.StatusTooManyRequests, "请求过于频繁，请稍后重试")
		return
	}

	// Always show same message regardless of whether user exists.
	matched := false
	defer func() {
		if entry := audit.EntryFromContext(r.Context()); entry != nil {
			setAuditActor(entry, s.sessionUser(r))
			entry.SetType(audit.TypeAuthPasswordResetRequest).
				SetTarget("email", email, email).
				SetResult(audit.ResultOK).
				SetBusiness("matched", matched)
		}
		s.render(w, r, "forgot.html", map[string]any{"Message": "如果该邮箱存在，我们已发送重置邮件"})
	}()

	user, err := s.deps.Store.Users().GetByEmail(r.Context(), email)
	if err != nil {
		return
	}
	if user == nil || !user.IsActive() {
		return
	}

	err = s.deps.Store.InTx(r.Context(), func(tx *store.Tx) error {
		if err := tx.Tokens().InvalidateUserPurpose(r.Context(), user.ID, auth.TokenPurposeReset); err != nil {
			return err
		}
		raw, err := s.deps.Auth.CreateOneTimeToken(r.Context(), tx, user.ID, auth.TokenPurposeReset)
		if err != nil {
			return err
		}
		payload := map[string]any{
			"user_name":  user.Name,
			"reset_url":  s.deps.Config.PublicURL("/reset?token=" + raw),
			"expires_at": time.Now().Add(time.Duration(s.deps.Config.Security.ResetTTLMinutes) * time.Minute).Format("2006-01-02 15:04"),
		}
		return s.deps.Mail.Enqueue(r.Context(), tx, user.Email, "reset", payload, "")
	})
	if err != nil {
		s.deps.Log.Error("forgot tx", slog.Any("error", err))
		return
	}
	matched = true
}

func (s *Server) handleReset(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		token := r.URL.Query().Get("token")
		if len(token) > maxOneTimeTokenLen {
			s.renderError(w, r, http.StatusGone, "重置链接已过期或无效，请重新申请")
			return
		}
		if _, ok := s.oneTimeUser(r.Context(), token, auth.TokenPurposeReset); !ok {
			s.renderError(w, r, http.StatusGone, "重置链接已过期或无效，请重新申请")
			return
		}
		s.render(w, r, "reset.html", map[string]any{"Token": token})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.csrfValid(r) {
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid form")
		return
	}
	rawToken := r.PostFormValue("token")
	password := r.PostFormValue("password")
	confirm := r.PostFormValue("confirm")

	if len(rawToken) > maxOneTimeTokenLen {
		auditTokenFailure(r, audit.TypeAuthPasswordResetFailed, "invalid_token", audit.ResultDenied, nil)
		s.renderError(w, r, http.StatusGone, "链接已过期或无效，请重新申请")
		return
	}
	if err := auth.ValidatePassword(password); err != nil {
		auditTokenFailure(r, audit.TypeAuthPasswordResetFailed, "password_policy", audit.ResultDenied, nil)
		s.render(w, r, "reset.html", map[string]any{"Error": err.Error(), "Token": rawToken})
		return
	}
	if password != confirm {
		auditTokenFailure(r, audit.TypeAuthPasswordResetFailed, "confirm_mismatch", audit.ResultDenied, nil)
		s.render(w, r, "reset.html", map[string]any{"Error": "两次输入的密码不一致", "Token": rawToken})
		return
	}
	hash, err := s.hasher.Hash(password)
	if err != nil {
		auditTokenFailure(r, audit.TypeAuthPasswordResetFailed, "hash_error", audit.ResultFailed, nil)
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}

	ctx := r.Context()
	var userID int64
	err = s.deps.Store.InTx(ctx, func(tx *store.Tx) error {
		uid, err := s.deps.Auth.ConsumeOneTimeToken(ctx, tx, rawToken, auth.TokenPurposeReset)
		if err != nil {
			return err
		}
		userID = uid
		if err := tx.Users().SetPassword(ctx, uid, hash, false); err != nil {
			return err
		}
		// The password update, the remaining one-time links and every session
		// commit together; a partial result must never be reported as success.
		return revokeCredentialsTx(ctx, tx, uid, nil)
	})
	if err != nil {
		if err.Error() == "invalid or expired token" {
			auditTokenFailure(r, audit.TypeAuthPasswordResetFailed, "invalid_token", audit.ResultDenied, nil)
			s.renderError(w, r, http.StatusGone, "链接已过期或无效，请重新申请")
			return
		}
		auditTokenFailure(r, audit.TypeAuthPasswordResetFailed, "store_error", audit.ResultFailed, auditUserTarget(userID))
		s.deps.Log.Error("reset failed", slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}

	// Sessions and unused one-time tokens were revoked in the same transaction
	// as the password update above.
	user, _ := s.deps.Store.Users().GetByID(ctx, userID)
	if entry := audit.EntryFromContext(ctx); entry != nil {
		if user != nil {
			setAuditActor(entry, user)
			entry.SetTarget("user", strconv.FormatInt(user.ID, 10), user.Email)
		} else {
			setAuditActor(entry, nil)
			entry.SetTarget("user", strconv.FormatInt(userID, 10), "")
		}
		entry.SetType(audit.TypeAuthPasswordReset).
			SetResult(audit.ResultOK).
			SetBusiness("sessions_revoked", true)
	}
	if user != nil {
		_ = s.deps.Mail.EnqueueDirect(ctx, user.Email, "password_changed", map[string]any{
			"user_name":  user.Name,
			"changed_at": time.Now().Format("2006-01-02 15:04:05"),
		}, "")
	}
	http.Redirect(w, r, "/login?message=密码已重置，请登录", http.StatusSeeOther)
}

// Invite acceptance sentinels distinguish a stale link from a storage error.
// Both roll the transaction back so the password and the token stay untouched.
var (
	errInviteStatusInvalid  = errors.New("invite target is not invited")
	errInviteAccountDeleted = errors.New("invite target is deleted")
)

func (s *Server) handleInvite(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		token := r.URL.Query().Get("token")
		if len(token) > maxOneTimeTokenLen {
			s.renderError(w, r, http.StatusGone, "邀请链接已过期或无效，请联系管理员")
			return
		}
		user, ok := s.oneTimeUser(r.Context(), token, auth.TokenPurposeInvite)
		if !ok {
			auditInvalidInviteToken(r, user)
			s.renderError(w, r, http.StatusGone, "邀请链接已过期或无效，请联系管理员")
			return
		}
		s.render(w, r, "invite.html", map[string]any{"Token": token})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.csrfValid(r) {
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid form")
		return
	}
	rawToken := r.PostFormValue("token")
	password := r.PostFormValue("password")
	confirm := r.PostFormValue("confirm")

	if len(rawToken) > maxOneTimeTokenLen {
		auditTokenFailure(r, audit.TypeAuthInviteAcceptFailed, "invalid_token", audit.ResultDenied, nil)
		s.renderError(w, r, http.StatusGone, "邀请链接已过期或无效，请联系管理员")
		return
	}
	// Reject a stale link before validating the submitted password so an
	// active, disabled, or deleted account never receives a password-policy
	// response for an invite it cannot accept.
	if user, ok := s.oneTimeUser(r.Context(), rawToken, auth.TokenPurposeInvite); !ok {
		if user != nil {
			auditInvalidInviteToken(r, user)
		} else {
			auditTokenFailure(r, audit.TypeAuthInviteAcceptFailed, "invalid_token", audit.ResultDenied, nil)
		}
		s.renderError(w, r, http.StatusGone, "邀请链接已过期或无效，请联系管理员")
		return
	}
	if err := auth.ValidatePassword(password); err != nil {
		auditTokenFailure(r, audit.TypeAuthInviteAcceptFailed, "password_policy", audit.ResultDenied, nil)
		s.render(w, r, "invite.html", map[string]any{"Error": err.Error(), "Token": rawToken})
		return
	}
	if password != confirm {
		auditTokenFailure(r, audit.TypeAuthInviteAcceptFailed, "confirm_mismatch", audit.ResultDenied, nil)
		s.render(w, r, "invite.html", map[string]any{"Error": "两次输入的密码不一致", "Token": rawToken})
		return
	}
	hash, err := s.hasher.Hash(password)
	if err != nil {
		auditTokenFailure(r, audit.TypeAuthInviteAcceptFailed, "hash_error", audit.ResultFailed, nil)
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}

	ctx := r.Context()
	var userID int64
	err = s.deps.Store.InTx(ctx, func(tx *store.Tx) error {
		uid, err := s.deps.Auth.ConsumeOneTimeToken(ctx, tx, rawToken, auth.TokenPurposeInvite)
		if err != nil {
			return err
		}
		userID = uid
		// An invite link is only an invitation while the account still awaits
		// its first login. A stale link for an active, disabled, or deleted
		// account must never overwrite its password or resurrect its sessions.
		user, err := tx.Users().GetByIDAny(ctx, uid)
		if err != nil {
			return err
		}
		if user.DeletedAt != nil {
			return errInviteAccountDeleted
		}
		if user.Status != "invited" {
			return errInviteStatusInvalid
		}
		if err := tx.Users().SetPassword(ctx, uid, hash, true); err != nil {
			return err
		}
		// Activation consumes every other invite/reset link and revokes any
		// session that predates the new password, all in this transaction.
		return revokeCredentialsTx(ctx, tx, uid, nil)
	})
	if err != nil {
		switch {
		case errors.Is(err, errInviteStatusInvalid):
			auditTokenFailure(r, audit.TypeAuthInviteAcceptFailed, "invalid_status", audit.ResultDenied, auditUserTarget(userID))
			s.renderError(w, r, http.StatusGone, "邀请链接已过期或无效，请联系管理员")
			return
		case errors.Is(err, errInviteAccountDeleted):
			auditTokenFailure(r, audit.TypeAuthInviteAcceptFailed, "invalid_token", audit.ResultDenied, auditUserTarget(userID))
			s.renderError(w, r, http.StatusGone, "邀请链接已过期或无效，请联系管理员")
			return
		case err.Error() == "invalid or expired token":
			auditTokenFailure(r, audit.TypeAuthInviteAcceptFailed, "invalid_token", audit.ResultDenied, nil)
			s.renderError(w, r, http.StatusGone, "邀请链接已过期或无效，请联系管理员")
			return
		}
		auditTokenFailure(r, audit.TypeAuthInviteAcceptFailed, "store_error", audit.ResultFailed, auditUserTarget(userID))
		s.deps.Log.Error("invite failed", slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}

	user, _ := s.deps.Store.Users().GetByID(ctx, userID)
	if entry := audit.EntryFromContext(ctx); entry != nil {
		if user != nil {
			setAuditActor(entry, user)
			entry.SetTarget("user", strconv.FormatInt(user.ID, 10), user.Email)
		} else {
			setAuditActor(entry, nil)
			entry.SetTarget("user", strconv.FormatInt(userID, 10), "")
		}
		entry.SetType(audit.TypeAuthInviteAccept).SetResult(audit.ResultOK)
	}
	http.Redirect(w, r, "/login?message=账号已激活，请登录", http.StatusSeeOther)
}

// setAuditActor fills the actor columns from user. A nil user is recorded as
// the anonymous actor so failed and public flows never inherit a stale session.
func setAuditActor(entry *audit.Entry, user *store.User) {
	if entry == nil {
		return
	}
	if user == nil {
		entry.SetActor(nil, "anonymous", "", "")
		return
	}
	id := user.ID
	entry.SetActor(&id, user.Role, user.Name, user.Email)
}

// auditUserTarget converts a resolved user ID into the optional target used by
// auditTokenFailure; zero means the token never resolved to a user.
func auditUserTarget(userID int64) *int64 {
	if userID == 0 {
		return nil
	}
	id := userID
	return &id
}

// auditTokenFailure marks a one-time-token flow (password reset or invite
// acceptance) as failed. userID stays nil until the token resolves to a user;
// without it the target is a redacted token, never the token value.
func auditTokenFailure(r *http.Request, auditType, stage, result string, userID *int64) {
	entry := audit.EntryFromContext(r.Context())
	if entry == nil {
		return
	}
	setAuditActor(entry, nil)
	entry.SetType(auditType).
		SetResult(result).
		SetReason(stage).
		SetBusiness("stage", stage)
	if userID != nil {
		entry.SetTarget("user", strconv.FormatInt(*userID, 10), "")
		return
	}
	entry.SetTarget("token", "[redacted]", "")
}

// auditInvalidInviteToken records why a resolved invite link cannot be used.
// It only writes when the token resolved to an account, so an unknown or
// expired token stays a redacted token target.
func auditInvalidInviteToken(r *http.Request, user *store.User) {
	if user == nil {
		return
	}
	reason := "invalid_status"
	if user.DeletedAt != nil {
		reason = "invalid_token"
	}
	auditTokenFailure(r, audit.TypeAuthInviteAcceptFailed, reason, audit.ResultDenied, auditUserTarget(user.ID))
}

func (s *Server) oneTimeUser(ctx context.Context, raw, purpose string) (*store.User, bool) {
	if raw == "" {
		return nil, false
	}
	token, err := s.deps.Store.Tokens().GetByHash(ctx, auth.HashToken(raw))
	if err != nil || token.ConsumedAt != nil || token.ExpiresAt <= time.Now().Unix() || token.Purpose != purpose {
		return nil, false
	}
	user, err := s.deps.Store.Users().GetByIDAny(ctx, token.UserID)
	if err != nil || user.DeletedAt != nil {
		return user, false
	}
	// An invite link is single-use and only valid while the account is still
	// waiting for its first login. Reset links keep their existing semantics.
	if purpose == auth.TokenPurposeInvite && user.Status != "invited" {
		return user, false
	}
	return user, true
}

// revokeUserSessionsTx deletes a user's sessions inside the caller's
// transaction. It is a variable so tests can exercise the failure path; the
// production value never changes.
var revokeUserSessionsTx = func(ctx context.Context, tx *store.Tx, userID int64, keepIDHash []byte) error {
	return tx.Sessions().DeleteByUser(ctx, userID, keepIDHash)
}

// invalidateOneTimeTokensTx consumes every unused invite and reset token of a
// user inside the caller's transaction. A password or invitation change must
// not leave an older link usable.
func invalidateOneTimeTokensTx(ctx context.Context, tx *store.Tx, userID int64) error {
	for _, purpose := range []string{auth.TokenPurposeInvite, auth.TokenPurposeReset} {
		if err := tx.Tokens().InvalidateUserPurpose(ctx, userID, purpose); err != nil {
			return err
		}
	}
	return nil
}

// revokeCredentialsTx revokes every session except keepIDHash and every unused
// one-time token in the caller's transaction. Callers run it as the last step
// of a security mutation so a failure rolls the whole change back.
func revokeCredentialsTx(ctx context.Context, tx *store.Tx, userID int64, keepIDHash []byte) error {
	if err := revokeUserSessionsTx(ctx, tx, userID, keepIDHash); err != nil {
		return fmt.Errorf("revoke sessions: %w", err)
	}
	return invalidateOneTimeTokensTx(ctx, tx, userID)
}
