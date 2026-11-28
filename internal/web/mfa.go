package web

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"jms2c/internal/audit"
	"jms2c/internal/auth/mfa"
	"jms2c/internal/store"
)

const (
	mfaCookieDev = "jms_mfa"
	mfaCookie    = "__Host-jms_mfa"
)

// mfaService returns the configured 2FA service, or nil when the deployment
// does not wire one (tests and old callers).
func (s *Server) mfaService() *mfa.Service { return s.deps.MFA }

func (s *Server) mfaCookieName() string {
	if s.deps.Config.Server.DevInsecureCookies {
		return mfaCookieDev
	}
	return mfaCookie
}

func (s *Server) mfaCookieValue(r *http.Request) string {
	c, err := r.Cookie(s.mfaCookieName())
	if err != nil {
		return ""
	}
	return c.Value
}

func (s *Server) writeMFACookie(w http.ResponseWriter, raw string, expiresAt int64) {
	maxAge := int(expiresAt - time.Now().Unix())
	if maxAge < 1 {
		maxAge = 1
	}
	http.SetCookie(w, &http.Cookie{
		Name:     s.mfaCookieName(),
		Value:    raw,
		Path:     "/",
		Expires:  time.Unix(expiresAt, 0).UTC(),
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   s.deps.Config.Server.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearMFACookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.mfaCookieName(),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
		HttpOnly: true,
		Secure:   s.deps.Config.Server.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

// startMFAChallenge creates the short-lived second-factor challenge, keeps the
// browser out of the account area until it is solved, and redirects to
// /login/2fa. It reports false when the user has no confirmed TOTP row so the
// caller can fall back to a normal session.
func (s *Server) startMFAChallenge(w http.ResponseWriter, r *http.Request, user *store.User, remember bool, returnTo string) bool {
	svc := s.mfaService()
	if svc == nil || !svc.Enabled() || user == nil {
		return false
	}
	raw, challenge, err := svc.CreateChallenge(r.Context(), user.ID, remember, returnTo)
	if err != nil {
		if errors.Is(err, mfa.ErrNotEnrolled) {
			return false
		}
		s.deps.Log.Error("create mfa challenge", slog.Int64("user_id", user.ID), slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return true
	}
	// A pending second factor must not inherit an existing authenticated
	// session from the same browser.
	_ = s.sessions.Destroy(r.Context(), s.sessionFromCookie(r))
	s.sessions.ClearCookie(w)
	s.writeMFACookie(w, raw, challenge.ExpiresAt)
	applyChallengeAudit := func(entry *audit.Entry) {
		setAuditActor(entry, user)
		entry.SetType(audit.TypeAuth2FAChallenge).
			SetTarget("user", strconv.FormatInt(user.ID, 10), user.Email).
			SetResult(audit.ResultOK).
			SetBusiness("remember", remember).
			SetBusiness("expires_at", challenge.ExpiresAt).
			SetBusiness("return_to_present", challenge.ReturnTo != "")
	}
	if entry := audit.EntryFromContext(r.Context()); entry != nil && entry.AuditType == "" {
		applyChallengeAudit(entry)
	} else {
		s.writeExtraAudit(r, applyChallengeAudit)
	}
	http.Redirect(w, r, "/login/2fa", http.StatusSeeOther)
	return true
}

// handleLogin2FA serves the second-factor page and its submission.
func (s *Server) handleLogin2FA(w http.ResponseWriter, r *http.Request) {
	svc := s.mfaService()
	if svc == nil || !svc.Enabled() {
		s.renderError(w, r, http.StatusNotFound, "Page Not Found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.showLogin2FA(w, r, http.StatusOK, "", r.URL.Query().Get("mode") == "recovery")
	case http.MethodPost:
		s.submitLogin2FA(w, r)
	default:
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) showLogin2FA(w http.ResponseWriter, r *http.Request, status int, errorMsg string, recovery bool) {
	svc := s.mfaService()
	raw := s.mfaCookieValue(r)
	challenge, err := svc.LoadChallenge(r.Context(), raw)
	if err != nil {
		s.clearMFACookie(w)
		s.render(w, r, "jms_login.html", map[string]any{
			"Title":    "登录",
			"Error":    "登录已过期，请重新登录",
			"AuthPage": true,
		})
		return
	}
	user, err := s.deps.Store.Users().GetByID(r.Context(), challenge.UserID)
	if err != nil || user == nil || !user.IsActive() {
		s.clearMFACookie(w)
		s.render(w, r, "jms_login.html", map[string]any{
			"Title":    "登录",
			"Error":    "登录已过期，请重新登录",
			"AuthPage": true,
		})
		return
	}
	email := ""
	if user != nil {
		email = user.Email
	}
	s.renderStatus(w, r, "jms_login_2fa.html", status, map[string]any{
		"Title":    "双重验证",
		"Email":    email,
		"CSRF":     challenge.CSRFToken,
		"Error":    errorMsg,
		"Recovery": recovery,
		"AuthPage": true,
	})
}

func (s *Server) submitLogin2FA(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid form")
		return
	}
	svc := s.mfaService()
	raw := s.mfaCookieValue(r)
	challenge, err := svc.LoadChallenge(r.Context(), raw)
	if err != nil {
		s.auditChallengeLookupFailure(r, err)
		s.clearMFACookie(w)
		s.renderStatus(w, r, "jms_login.html", http.StatusBadRequest, map[string]any{
			"Title":    "登录",
			"Error":    "登录已过期，请重新登录",
			"AuthPage": true,
		})
		return
	}
	if !mfa.ValidateChallengeCSRF(challenge, r.PostFormValue("_csrf")) {
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	recovery := r.PostFormValue("mode") == "recovery"
	code := strings.TrimSpace(r.PostFormValue("code"))
	ip := s.deps.Audit.ClientIP(r)
	ctx := mfa.WithClientIP(r.Context(), ip)

	result, err := svc.AttemptChallenge(ctx, raw, code, recovery)
	if err != nil {
		var rateErr *mfa.RateLimitError
		if errors.As(err, &rateErr) {
			s.setRetryAfter(w, rateErr.RetryAfter)
			s.renderLogin2FAStatus(w, r, http.StatusTooManyRequests, "请求过于频繁，请稍后再试", recovery)
			return
		}
		if mfa.IsInvalidCode(err) {
			s.audit2FAFailure(r, challenge, mfa.FailureReason(err), recovery)
			if _, loadErr := svc.LoadChallenge(r.Context(), raw); loadErr != nil {
				// The fifth failure or an expired challenge destroys the row.
				s.clearMFACookie(w)
				s.renderStatus(w, r, "jms_login.html", http.StatusUnauthorized, map[string]any{
					"Title":    "登录",
					"Error":    "验证码无效或已过期，请重新登录",
					"AuthPage": true,
				})
				return
			}
			s.renderLogin2FAStatus(w, r, http.StatusUnauthorized, "验证码无效或已过期", recovery)
			return
		}
		s.deps.Log.Error("verify mfa challenge", slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}

	user, err := s.deps.Store.Users().GetByID(r.Context(), challenge.UserID)
	if err != nil || user == nil || !user.IsActive() {
		s.clearMFACookie(w)
		s.renderError(w, r, http.StatusForbidden, "无法完成登录")
		return
	}
	s.completeSecondFactor(w, r, user, challenge, result)
}

// renderLogin2FAStatus redraws the challenge page without re-reading cookies.
func (s *Server) renderLogin2FAStatus(w http.ResponseWriter, r *http.Request, status int, errorMsg string, recovery bool) {
	svc := s.mfaService()
	challenge, err := svc.LoadChallenge(r.Context(), s.mfaCookieValue(r))
	if err != nil {
		s.clearMFACookie(w)
		s.render(w, r, "jms_login.html", map[string]any{
			"Title":    "登录",
			"Error":    "登录已过期，请重新登录",
			"AuthPage": true,
		})
		return
	}
	user, _ := s.deps.Store.Users().GetByID(r.Context(), challenge.UserID)
	email := ""
	if user != nil {
		email = user.Email
	}
	s.renderStatus(w, r, "jms_login_2fa.html", status, map[string]any{
		"Title":    "双重验证",
		"Email":    email,
		"CSRF":     challenge.CSRFToken,
		"Error":    errorMsg,
		"Recovery": recovery,
		"AuthPage": true,
	})
}

func (s *Server) audit2FAFailure(r *http.Request, challenge *store.MFAChallenge, reason string, recovery bool) {
	if challenge == nil {
		return
	}
	entry := audit.EntryFromContext(r.Context())
	if entry == nil {
		return
	}
	user, _ := s.deps.Store.Users().GetByID(r.Context(), challenge.UserID)
	setAuditActor(entry, user)
	entry.SetType(audit.TypeAuth2FAFailed).
		SetTarget("user", strconv.FormatInt(challenge.UserID, 10), "").
		SetResult(audit.ResultDenied).
		SetReason(reason).
		SetBusiness("recovery", recovery)
}

// auditChallengeLookupFailure records a POST with a missing or expired
// challenge. The row has no user target because the cookie no longer resolves
// to one; the reason still distinguishes expiry from an unknown challenge.
func (s *Server) auditChallengeLookupFailure(r *http.Request, err error) {
	if !mfa.IsInvalidCode(err) {
		return
	}
	entry := audit.EntryFromContext(r.Context())
	if entry == nil {
		return
	}
	setAuditActor(entry, nil)
	entry.SetType(audit.TypeAuth2FAFailed).
		SetResult(audit.ResultDenied).
		SetReason(mfa.FailureReason(err))
}

func (s *Server) completeSecondFactor(w http.ResponseWriter, r *http.Request, user *store.User, challenge *store.MFAChallenge, result mfa.VerifyResult) {
	ctx := r.Context()
	_ = s.sessions.Destroy(ctx, s.sessionFromCookie(r))
	s.clearMFACookie(w)
	_ = s.deps.Store.Users().TouchLogin(ctx, user.ID)
	rawIP := s.deps.Audit.ClientIP(r)
	raw, sess, err := s.sessions.Create(ctx, user.ID, challenge.Remember, s.deps.Audit.HashIP(rawIP), r.UserAgent())
	if err != nil {
		s.deps.Log.Error("create session after mfa", slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	s.sessions.WriteCookie(w, raw, challenge.Remember, sess.ExpiresAt)

	if entry := audit.EntryFromContext(ctx); entry != nil {
		setAuditActor(entry, user)
		entry.SetType(audit.TypeAuth2FASuccess).
			SetTarget("user", strconv.FormatInt(user.ID, 10), user.Email).
			SetResult(audit.ResultOK).
			SetBusiness("recovery", result.UsedRecovery).
			SetBusiness("drift_step", result.DriftStep).
			SetBusiness("remember", challenge.Remember)
	}
	if result.UsedRecovery {
		s.writeExtraAudit(r, func(entry *audit.Entry) {
			setAuditActor(entry, user)
			entry.SetType(audit.TypeAuth2FARecoveryUsed).
				SetTarget("user", strconv.FormatInt(user.ID, 10), user.Email).
				SetResult(audit.ResultOK).
				SetBusiness("remaining", result.Remaining)
		})
	}
	s.writeExtraAudit(r, func(entry *audit.Entry) {
		setAuditActor(entry, user)
		entry.SetType(audit.TypeAuthLogin).
			SetTarget("user", strconv.FormatInt(user.ID, 10), user.Email).
			SetResult(audit.ResultOK).
			SetBusiness("remember", challenge.Remember).
			SetBusiness("second_factor", "totp")
	})
	http.Redirect(w, r, s.safeNext(challenge.ReturnTo, user), http.StatusSeeOther)
}

func (s *Server) handleLogin2FACancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid form")
		return
	}
	svc := s.mfaService()
	if svc == nil {
		s.renderError(w, r, http.StatusNotFound, "Page Not Found")
		return
	}
	raw := s.mfaCookieValue(r)
	var challenge *store.MFAChallenge
	if raw != "" {
		challenge, _ = svc.LoadChallenge(r.Context(), raw)
	}
	if challenge != nil && !mfa.ValidateChallengeCSRF(challenge, r.PostFormValue("_csrf")) {
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	if challenge != nil {
		s.audit2FAFailure(r, challenge, "cancelled", false)
	}
	if err := svc.CancelChallenge(r.Context(), raw); err != nil {
		s.deps.Log.Error("cancel mfa challenge", slog.Any("error", err))
	}
	s.clearMFACookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// writeExtraAudit appends a second row for a request that produces more than
// one audit event (for example auth.2fa.success + auth.login).
func (s *Server) writeExtraAudit(r *http.Request, apply func(*audit.Entry)) {
	if s.deps.Audit == nil || apply == nil {
		return
	}
	requestID, _ := r.Context().Value(ctxRequestID{}).(string)
	ip, ipSource := s.clientIP(r)
	entry := audit.NewEntry(r, requestID, ip, ipSource)
	apply(entry)
	entry.Finalize(0, 0, 0)
	if err := s.deps.Audit.WriteEntry(r.Context(), entry); err != nil {
		s.deps.Log.Error("write extra audit", slog.String("audit_type", entry.AuditType), slog.Any("error", err))
	}
}

// ---------------------------------------------------------------------------
// Account settings: TOTP
// ---------------------------------------------------------------------------

type totpSettingsView struct {
	Visible           bool
	GloballyEnabled   bool
	Enabled           bool
	Pending           bool
	ConfirmedAt       *int64
	RecoveryRemaining int
	RecoveryWarning   bool
	CanManage         bool
}

// applySecuritySettings fills the 2FA and OIDC sections of /account/settings.
func (s *Server) applySecuritySettings(r *http.Request, data map[string]any) {
	user := s.sessionUser(r)
	if user == nil {
		return
	}
	svc := s.mfaService()
	view := totpSettingsView{}
	if svc != nil {
		view.Visible = user.IsAdmin() || s.deps.Config.Security.TOTP.UserEnrollment
		view.GloballyEnabled = svc.Enabled()
		view.CanManage = view.Visible && view.GloballyEnabled && svc.CanEnroll(user)
		status, err := svc.Status(r.Context(), user.ID)
		if err != nil {
			s.deps.Log.Error("load totp status", slog.Int64("user_id", user.ID), slog.Any("error", err))
		} else {
			view.Enabled = status.Enabled
			view.Pending = status.Pending
			view.ConfirmedAt = status.ConfirmedAt
			view.RecoveryRemaining = status.RecoveryCodesRemaining
			view.RecoveryWarning = status.Enabled && status.RecoveryCodesRemaining <= 2
		}
	}
	data["TOTP"] = view
	s.applyOIDCSettings(r, data)
}

func (s *Server) handleAccount2FAStart(w http.ResponseWriter, r *http.Request) {
	svc := s.accountMFAService(w, r)
	if svc == nil {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	user := s.requireSessionUser(w, r)
	if user == nil {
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
	enrollment, err := svc.StartEnrollment(r.Context(), user, r.PostFormValue("password"))
	if err != nil {
		s.renderMFAError(w, r, err, "启用双重验证失败")
		return
	}
	s.renderAccountSettingsWith(w, r, http.StatusOK, "", map[string]any{
		"TOTPEnrollment": enrollment,
		"Message":        "请在 10 分钟内用认证器输入 6 位验证码完成启用。",
	})
}

func (s *Server) handleAccount2FAEnable(w http.ResponseWriter, r *http.Request) {
	svc := s.accountMFAService(w, r)
	if svc == nil {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	user := s.requireSessionUser(w, r)
	if user == nil {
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
	codes, err := svc.ConfirmEnrollment(r.Context(), user.ID, r.PostFormValue("code"))
	if err != nil {
		s.renderMFAError(w, r, err, "无法启用双重验证")
		return
	}
	if entry := audit.EntryFromContext(r.Context()); entry != nil {
		setAuditActor(entry, user)
		entry.SetType(audit.TypeAuth2FAEnabled).
			SetTarget("user", strconv.FormatInt(user.ID, 10), user.Email).
			SetResult(audit.ResultOK).
			SetBusiness("recovery_codes", codes.Count()).
			SetBusiness("sessions_revoked", 0)
	}
	s.enqueueAccountMail(r.Context(), user.Email, "security_2fa_enabled", map[string]any{
		"user_name":    user.Name,
		"enabled_at":   time.Now().Format("2006-01-02 15:04:05"),
		"settings_url": s.deps.Config.PublicURL("/account/settings"),
	})
	s.renderAccountSettingsWith(w, r, http.StatusOK, "", map[string]any{
		"RecoveryCodes": codes,
		"Message":       "双重验证已启用。请立即保存恢复码，离开页面后不再显示。",
	})
}

func (s *Server) handleAccount2FADisable(w http.ResponseWriter, r *http.Request) {
	svc := s.accountMFAService(w, r)
	if svc == nil {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	user := s.requireSessionUser(w, r)
	if user == nil {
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
	ctx := r.Context()
	sess, _ := ctx.Value(ctxSession{}).(*store.Session)
	var keep []byte
	if sess != nil {
		keep = sess.IDHash
	}
	// The TOTP rows, session revocation and one-time-token invalidation commit
	// together, so a revocation failure never leaves 2FA off with live sessions.
	err := svc.Disable(ctx, user, r.PostFormValue("password"), r.PostFormValue("code"),
		func(cleanupCtx context.Context, tx *store.Tx, userID int64) error {
			return revokeCredentialsTx(cleanupCtx, tx, userID, keep)
		})
	if err != nil {
		if errors.Is(err, mfa.ErrCleanupFailed) {
			s.deps.Log.Error("revoke credentials after 2fa disable", slog.Any("error", err))
			if entry := audit.EntryFromContext(ctx); entry != nil {
				setAuditActor(entry, user)
				entry.SetType(audit.TypeAuth2FADisabled).
					SetTarget("user", strconv.FormatInt(user.ID, 10), user.Email).
					SetResult(audit.ResultFailed).
					SetReason("cleanup_failed")
			}
			s.renderError(w, r, http.StatusInternalServerError, "关闭双重验证失败，未做任何更改，请重试")
			return
		}
		s.renderMFAError(w, r, err, "关闭双重验证失败")
		return
	}
	if entry := audit.EntryFromContext(ctx); entry != nil {
		setAuditActor(entry, user)
		entry.SetType(audit.TypeAuth2FADisabled).
			SetTarget("user", strconv.FormatInt(user.ID, 10), user.Email).
			SetResult(audit.ResultOK).
			SetBusiness("sessions_revoked", true)
	}
	s.enqueueAccountMail(ctx, user.Email, "security_2fa_disabled", map[string]any{
		"user_name":    user.Name,
		"disabled_at":  time.Now().Format("2006-01-02 15:04:05"),
		"settings_url": s.deps.Config.PublicURL("/account/settings"),
	})
	http.Redirect(w, r, "/account/settings?message=双重验证已关闭", http.StatusSeeOther)
}

func (s *Server) handleAccount2FARegenerate(w http.ResponseWriter, r *http.Request) {
	svc := s.accountMFAService(w, r)
	if svc == nil {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	user := s.requireSessionUser(w, r)
	if user == nil {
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
	codes, err := svc.RegenerateRecovery(r.Context(), user.ID,
		r.PostFormValue("password"), r.PostFormValue("code"))
	if err != nil {
		s.renderMFAError(w, r, err, "重新生成恢复码失败")
		return
	}
	if entry := audit.EntryFromContext(r.Context()); entry != nil {
		setAuditActor(entry, user)
		entry.SetType(audit.TypeAuth2FARecoveryRegenerate).
			SetTarget("user", strconv.FormatInt(user.ID, 10), user.Email).
			SetResult(audit.ResultOK).
			SetBusiness("count", codes.Count()).
			SetBusiness("old_invalidated", true)
	}
	s.renderAccountSettingsWith(w, r, http.StatusOK, "", map[string]any{
		"RecoveryCodes": codes,
		"Message":       "恢复码已重新生成。旧恢复码立即失效，请保存新恢复码。",
	})
}

// handleAdmin2FAReset implements POST /admin/users/{id}/2fa/reset. The caller
// has already validated CSRF and loaded target/actor.
func (s *Server) handleAdmin2FAReset(w http.ResponseWriter, r *http.Request, target, actor *store.User) {
	svc := s.mfaService()
	if svc == nil {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	if actor == nil || !actor.IsAdmin() {
		s.renderError(w, r, http.StatusForbidden, "Forbidden")
		return
	}
	if target.ID == actor.ID {
		s.auditAdmin2FADenied(r, actor, target, "self_reset")
		s.renderError(w, r, http.StatusConflict, "不能重置自己的双重验证，请使用 CLI")
		return
	}
	if target.DeletedAt != nil {
		s.renderError(w, r, http.StatusConflict, "已删除账号不能重置双重验证")
		return
	}
	if r.PostFormValue("confirm") != "1" {
		s.renderError(w, r, http.StatusBadRequest, "请二次确认重置操作")
		return
	}
	if !svc.VerifyPassword(actor, r.PostFormValue("password")) {
		s.auditAdmin2FADenied(r, actor, target, "admin_password")
		s.renderError(w, r, http.StatusForbidden, "管理员密码错误")
		return
	}
	ctx := r.Context()
	info, err := svc.AdminResetWithInfo(ctx, actor, target.ID,
		func(cleanupCtx context.Context, tx *store.Tx, userID int64) error {
			return revokeCredentialsTx(cleanupCtx, tx, userID, nil)
		})
	if err != nil {
		if errors.Is(err, mfa.ErrCleanupFailed) {
			s.deps.Log.Error("revoke credentials after admin 2fa reset", slog.Any("error", err))
			if entry := audit.EntryFromContext(ctx); entry != nil {
				setAuditActor(entry, actor)
				entry.SetType(audit.TypeAdmin2FAReset).
					SetTarget("user", strconv.FormatInt(target.ID, 10), target.Email).
					SetResult(audit.ResultFailed).
					SetReason("cleanup_failed").
					SetBusiness("target_user_id", target.ID)
			}
			s.renderError(w, r, http.StatusInternalServerError, "双重验证重置失败，未做任何更改，请重试")
			return
		}
		switch {
		case errors.Is(err, mfa.ErrAdminSelfReset):
			s.renderError(w, r, http.StatusConflict, "不能重置自己的双重验证，请使用 CLI")
		case errors.Is(err, store.ErrNotFound):
			s.renderError(w, r, http.StatusNotFound, "Not Found")
		default:
			s.deps.Log.Error("admin reset 2fa", slog.Any("error", err))
			s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}
	if entry := audit.EntryFromContext(ctx); entry != nil {
		setAuditActor(entry, actor)
		entry.SetType(audit.TypeAdmin2FAReset).
			SetTarget("user", strconv.FormatInt(target.ID, 10), target.Email).
			SetResult(audit.ResultOK).
			SetBusiness("target_user_id", target.ID).
			SetBusiness("had_totp", info.HadTOTP).
			SetBusiness("had_pending", info.HadPending).
			SetBusiness("sessions_revoked", true)
	}
	if info.HadTOTP || info.HadPending || info.RecoveryCodesDeleted > 0 {
		s.enqueueAccountMail(ctx, target.Email, "security_2fa_reset", map[string]any{
			"user_name":    target.Name,
			"reset_at":     time.Now().Format("2006-01-02 15:04:05"),
			"settings_url": s.deps.Config.PublicURL("/account/settings"),
		})
	}
	http.Redirect(w, r, "/admin/users/"+strconv.FormatInt(target.ID, 10)+"/actions?message=双重验证已重置", http.StatusSeeOther)
}

// auditAdmin2FADenied records a rejected administrator reset attempt.
func (s *Server) auditAdmin2FADenied(r *http.Request, actor, target *store.User, reason string) {
	entry := audit.EntryFromContext(r.Context())
	if entry == nil {
		return
	}
	setAuditActor(entry, actor)
	entry.SetType(audit.TypeAdmin2FAReset).
		SetTarget("user", strconv.FormatInt(target.ID, 10), target.Email).
		SetResult(audit.ResultDenied).
		SetReason(reason).
		SetBusiness("target_user_id", target.ID)
}

func (s *Server) accountMFAService(w http.ResponseWriter, r *http.Request) *mfa.Service {
	svc := s.mfaService()
	if svc == nil || !svc.Enabled() {
		s.renderError(w, r, http.StatusNotFound, "Page Not Found")
		return nil
	}
	return svc
}

func (s *Server) requireSessionUser(w http.ResponseWriter, r *http.Request) *store.User {
	user := s.sessionUser(r)
	if user == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return nil
	}
	return user
}

// renderMFAError maps service failures to safe pages. Verification failures use
// the unified message and never distinguish TOTP, recovery, replay or expiry.
func (s *Server) renderMFAError(w http.ResponseWriter, r *http.Request, err error, title string) {
	var rateErr *mfa.RateLimitError
	switch {
	case errors.As(err, &rateErr):
		s.setRetryAfter(w, rateErr.RetryAfter)
		s.renderError(w, r, http.StatusTooManyRequests, "请求过于频繁，请稍后再试")
	case mfa.IsInvalidCode(err):
		s.renderAccountSettingsWith(w, r, http.StatusBadRequest, "验证码无效或已过期", nil)
	case errors.Is(err, mfa.ErrInvalidPassword):
		s.renderAccountSettingsWith(w, r, http.StatusUnauthorized, "当前密码错误", nil)
	case errors.Is(err, mfa.ErrDisabled):
		s.renderError(w, r, http.StatusNotFound, "双重验证已关闭")
	case errors.Is(err, mfa.ErrAlreadyEnabled):
		s.renderAccountSettingsWith(w, r, http.StatusConflict, "双重验证已启用", nil)
	case errors.Is(err, mfa.ErrNotEnrolled):
		s.renderAccountSettingsWith(w, r, http.StatusConflict, "双重验证尚未启用", nil)
	case errors.Is(err, mfa.ErrNotAllowed):
		s.renderError(w, r, http.StatusForbidden, "当前账号不能执行此操作")
	default:
		s.deps.Log.Error("mfa operation", slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, title)
	}
}
