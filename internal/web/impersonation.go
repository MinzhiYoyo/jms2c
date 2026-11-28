package web

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"jms2c/internal/audit"
	"jms2c/internal/auth"
	"jms2c/internal/impersonation"
	"jms2c/internal/logger"
	"jms2c/internal/store"
)

const (
	impersonationCookieDev = "jms_imp"
	impersonationCookie    = "__Host-jms_imp"
	// endReasonFeatureDisabled closes a session when an administrator turns
	// the feature off while a cookie is still presented.
	endReasonFeatureDisabled = "feature_disabled"
)

// impersonationState is the request-local view of a validated session.
type impersonationState struct {
	Active *impersonation.Active
	CSRF   string
}

func (state *impersonationState) remaining(now int64) int64 {
	if state == nil || state.Active == nil {
		return 0
	}
	return state.Active.Remaining(now)
}

// impersonationBanner is the data every layout needs for the read-only banner.
type impersonationBanner struct {
	TargetName       string
	TargetEmail      string
	AdminName        string
	AdminEmail       string
	RemainingMinutes int64
	CSRF             string
}

func (s *Server) impersonationFrom(r *http.Request) *impersonationState {
	state, _ := r.Context().Value(ctxImpersonation{}).(*impersonationState)
	return state
}

func (s *Server) impersonationView(state *impersonationState) impersonationBanner {
	if state == nil || state.Active == nil || state.Active.Target == nil {
		return impersonationBanner{}
	}
	target := state.Active.Target
	admin := state.Active.Admin
	banner := impersonationBanner{
		TargetName:  target.Name,
		TargetEmail: target.Email,
		CSRF:        state.CSRF,
	}
	if banner.TargetName == "" {
		banner.TargetName = target.Email
	}
	if admin != nil {
		banner.AdminName = admin.Name
		banner.AdminEmail = admin.Email
		if banner.AdminName == "" {
			banner.AdminName = admin.Email
		}
	}
	seconds := state.remaining(time.Now().Unix())
	if seconds > 0 {
		banner.RemainingMinutes = (seconds + 59) / 60
	}
	return banner
}

func (s *Server) impersonationCookieName() string {
	if s.deps.Config.Server.DevInsecureCookies {
		return impersonationCookieDev
	}
	return impersonationCookie
}

func (s *Server) impersonationCookie(r *http.Request) string {
	c, err := r.Cookie(s.impersonationCookieName())
	if err != nil {
		return ""
	}
	return c.Value
}

func (s *Server) writeImpersonationCookie(w http.ResponseWriter, token string, expiresAt int64) {
	maxAge := int(expiresAt - time.Now().Unix())
	if maxAge < 1 {
		maxAge = 1
	}
	http.SetCookie(w, &http.Cookie{
		Name:     s.impersonationCookieName(),
		Value:    token,
		Path:     "/",
		Expires:  time.Unix(expiresAt, 0).UTC(),
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   s.deps.Config.Server.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearImpersonationCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.impersonationCookieName(),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
		HttpOnly: true,
		Secure:   s.deps.Config.Server.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) impersonationAvailable(user *store.User) bool {
	return s.deps.Impersonation != nil &&
		s.deps.Impersonation.Enabled() &&
		user != nil &&
		user.IsActive() &&
		user.Role == "user"
}

// impersonationMW replaces the effective user when a valid impersonation
// cookie is present. The administrator identity stays in ctxRealUser and in
// the audit actor columns.
func (s *Server) impersonationMW(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := s.impersonationCookie(r)
		if raw == "" {
			next.ServeHTTP(w, r)
			return
		}
		ctx := r.Context()
		if s.deps.Impersonation == nil {
			s.clearImpersonationCookie(w)
			next.ServeHTTP(w, r)
			return
		}
		now := time.Now().Unix()

		if !s.deps.Impersonation.Enabled() {
			if sess, err := s.deps.Store.Impersonation().GetActiveByTokenHash(ctx, auth.HashToken(raw)); err == nil {
				if changed, endErr := s.deps.Store.Impersonation().End(ctx, sess.ID, endReasonFeatureDisabled, now); endErr == nil && changed {
					endedAt := now
					sess.EndedAt = &endedAt
					sess.EndReason = endReasonFeatureDisabled
					s.auditImpersonationEnd(r, &impersonation.Active{Session: sess})
				}
			}
			s.clearImpersonationCookie(w)
			next.ServeHTTP(w, r)
			return
		}

		var adminSessionHash []byte
		if sess, ok := ctx.Value(ctxSession{}).(*store.Session); ok && sess != nil {
			adminSessionHash = sess.IDHash
		}
		active, err := s.deps.Impersonation.Load(ctx, raw, adminSessionHash, now)
		if err == nil && active != nil && active.Target != nil {
			state := &impersonationState{Active: active, CSRF: active.Session.CSRFToken}
			ctx = context.WithValue(ctx, ctxImpersonation{}, state)
			ctx = context.WithValue(ctx, ctxUser{}, active.Target)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		s.clearImpersonationCookie(w)
		if active != nil && active.Session != nil && active.Session.EndedAt != nil {
			s.auditImpersonationEnd(r, active)
		}
		switch {
		case errors.Is(err, impersonation.ErrExpired):
			s.redirectImpersonationEnded(w, r, active, "expired")
			s.finalizeAuditNow(w, r)
			return
		case errors.Is(err, impersonation.ErrTargetInactive):
			s.redirectImpersonationEnded(w, r, active, "target_inactive")
			s.finalizeAuditNow(w, r)
			return
		case errors.Is(err, impersonation.ErrSessionRevoked), errors.Is(err, impersonation.ErrAdminInactive):
			http.Redirect(w, r, "/login", http.StatusFound)
			s.finalizeAuditNow(w, r)
			return
		case errors.Is(err, impersonation.ErrNoSession):
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		default:
			if err != nil {
				s.deps.Log.Error("load impersonation session", slog.Any("error", err))
			}
			http.Redirect(w, r, "/login", http.StatusFound)
			s.finalizeAuditNow(w, r)
			return
		}
	})
}

func (s *Server) redirectImpersonationEnded(w http.ResponseWriter, r *http.Request, active *impersonation.Active, reason string) {
	targetID := int64(0)
	if active != nil && active.Session != nil {
		targetID = active.Session.TargetUserID
	}
	if targetID <= 0 {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	http.Redirect(w, r, "/admin/users/"+strconv.FormatInt(targetID, 10)+"/actions?impersonation="+reason, http.StatusFound)
}

// readOnlyMW enforces the method-level read-only boundary. It runs before the
// mux so no business handler can observe a forbidden write.
func (s *Server) readOnlyMW(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state := s.impersonationFrom(r)
		if state == nil {
			next.ServeHTTP(w, r)
			return
		}
		if pathPrefix(r.URL.Path, "/admin") {
			s.denyReadOnly(r, "read_only")
			s.renderError(w, r, http.StatusForbidden, "Forbidden")
			s.finalizeAuditNow(w, r)
			return
		}
		// The policy rejects /auth/oidc/... even for GET, so an impersonated
		// browser can neither start nor finish an SSO login. The OIDC handler
		// repeats the check in case this middleware is ever bypassed.
		if !impersonation.IsReadOnlyRequest(r.Method, r.URL.Path) {
			reason := "read_only"
			if r.Method == http.MethodPost || r.Method == http.MethodPut ||
				r.Method == http.MethodPatch || r.Method == http.MethodDelete {
				if !s.csrfValid(r) {
					reason = "csrf"
				}
			}
			s.denyReadOnly(r, reason)
			s.renderError(w, r, http.StatusForbidden, "Forbidden")
			s.finalizeAuditNow(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// auditRequestPath returns the request path in a form safe for detail_json:
// download bearer tokens are redacted and the value is capped like the access
// log. logger.RedactPath also collapses //d/{token}/... before parsing.
func auditRequestPath(r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	return clampHeaderValue(logger.RedactPath(r.URL.Path), maxLoggedPathLen)
}

// auditRequestMethod caps the method stored in detail_json. Custom methods are
// client-controlled and must not grow the row.
func auditRequestMethod(r *http.Request) string {
	if r == nil {
		return ""
	}
	return clampHeaderValue(r.Method, 16)
}

// denyReadOnly records the refused request on the unified audit entry. The
// actor is always the real administrator, never the impersonated user.
func (s *Server) denyReadOnly(r *http.Request, reason string) {
	entry := audit.EntryFromContext(r.Context())
	if entry == nil {
		return
	}
	actor := s.realSessionUser(r)
	if actor != nil {
		setAuditActor(entry, actor)
	}
	entry.SetType(audit.TypeSecurityAuthzDenied).
		SetResult(audit.ResultDenied).
		SetReason(reason).
		SetBusiness("method", auditRequestMethod(r)).
		SetBusiness("path", auditRequestPath(r)).
		SetBusiness("admin_route", pathPrefix(r.URL.Path, "/admin"))
	if state := s.impersonationFrom(r); state != nil && state.Active != nil {
		if state.Active.Target != nil {
			entry.SetTarget("user", strconv.FormatInt(state.Active.Target.ID, 10), state.Active.Target.Email).
				SetBusiness("effective_user_id", state.Active.Target.ID)
		}
		entry.SetBusiness("impersonation_id", state.Active.Session.ID)
	}
}

func (s *Server) auditImpersonationEnd(r *http.Request, active *impersonation.Active) {
	s.writeImpersonationEnd(r, active, "")
}

// writeImpersonationEnd fills the current request entry with an end row. When
// the session was already ended by another caller (EndedAt nil) it writes
// nothing, keeping the transition single-audited.
func (s *Server) writeImpersonationEnd(r *http.Request, active *impersonation.Active, reasonOverride string) {
	entry := audit.EntryFromContext(r.Context())
	if entry == nil || active == nil || active.Session == nil || active.Session.EndedAt == nil {
		return
	}
	reason := active.Session.EndReason
	if reasonOverride != "" {
		reason = reasonOverride
	}
	entry.SetType(audit.TypeAdminImpersonateEnd).
		SetResult(audit.ResultOK).
		SetReason(reason).
		SetBusiness("impersonation_id", active.Session.ID).
		SetBusiness("target_user_id", active.Session.TargetUserID).
		SetBusiness("effective_user_id", active.Session.TargetUserID).
		SetBusiness("end_reason", reason)
	if active.Session.EndedAt != nil {
		entry.SetBusiness("duration_s", *active.Session.EndedAt-active.Session.CreatedAt)
	}
	if active.Admin != nil {
		actorID := active.Admin.ID
		entry.SetActor(&actorID, active.Admin.Role, active.Admin.Name, active.Admin.Email)
	} else {
		actorID := active.Session.AdminID
		entry.SetActor(&actorID, "admin", "", "")
	}
	if active.Target != nil {
		entry.SetTarget("user", strconv.FormatInt(active.Target.ID, 10), active.Target.Email)
	} else {
		entry.SetTarget("user", strconv.FormatInt(active.Session.TargetUserID, 10), "")
	}
}

// writeExtraImpersonationEnd appends a standalone end row for sessions ended
// outside the request flow, such as a replaced session or a system cleanup.
func (s *Server) writeExtraImpersonationEnd(r *http.Request, sess *store.ImpersonationSession,
	admin *store.User, reason, source string) {
	if sess == nil || s.deps.Audit == nil {
		return
	}
	requestID, _ := r.Context().Value(ctxRequestID{}).(string)
	ip, ipSource := s.clientIP(r)
	entry := audit.NewEntry(r, requestID, ip, ipSource)
	entry.SetSource(source).
		SetType(audit.TypeAdminImpersonateEnd).
		SetResult(audit.ResultOK).
		SetReason(reason).
		SetTarget("user", strconv.FormatInt(sess.TargetUserID, 10), "").
		SetBusiness("impersonation_id", sess.ID).
		SetBusiness("target_user_id", sess.TargetUserID).
		SetBusiness("effective_user_id", sess.TargetUserID).
		SetBusiness("end_reason", reason)
	if admin != nil {
		actorID := admin.ID
		entry.SetActor(&actorID, admin.Role, admin.Name, admin.Email)
	} else {
		actorID := sess.AdminID
		entry.SetActor(&actorID, "admin", "", "")
	}
	if sess.EndedAt != nil {
		entry.SetBusiness("duration_s", *sess.EndedAt-sess.CreatedAt)
	}
	entry.Finalize(0, 0, 0)
	if err := s.deps.Audit.WriteEntry(r.Context(), entry); err != nil {
		s.deps.Log.Error("write impersonation end audit", slog.Any("error", err))
	}
}

// handleAdminImpersonateStart implements POST /admin/users/{id}/impersonate.
func (s *Server) handleAdminImpersonateStart(w http.ResponseWriter, r *http.Request, rawID string) {
	admin := s.realSessionUser(r)
	if admin == nil || !admin.IsAdmin() {
		s.renderError(w, r, http.StatusForbidden, "Forbidden")
		return
	}
	targetID, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || targetID <= 0 {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	if s.deps.Impersonation == nil || !s.deps.Impersonation.Enabled() {
		s.auditImpersonateDenied(r, admin, targetID, "feature_disabled")
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	if !s.csrfValid(r) {
		s.auditImpersonateDenied(r, admin, targetID, "csrf")
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "表单无效")
		return
	}
	sess, _ := r.Context().Value(ctxSession{}).(*store.Session)
	var adminHash []byte
	if sess != nil {
		adminHash = sess.IDHash
	}
	result, startErr := s.deps.Impersonation.Start(r.Context(), admin, adminHash, targetID,
		r.PostFormValue("reason"), r.PostFormValue("confirm") == "1")
	if startErr != nil {
		reason := impersonation.DenialReason(startErr)
		if reason == "" {
			switch {
			case errors.Is(startErr, impersonation.ErrNotAdmin), errors.Is(startErr, impersonation.ErrNoAdminSession):
				reason = "not_admin"
			}
		}
		var rl *impersonation.RateLimitError
		switch {
		case errors.As(startErr, &rl):
			s.setRetryAfter(w, rl.RetryAfter)
			s.renderError(w, r, http.StatusTooManyRequests, "请求过于频繁，请稍后再试")
		case errors.Is(startErr, impersonation.ErrDisabled):
			s.auditImpersonateDenied(r, admin, targetID, reason)
			s.renderError(w, r, http.StatusNotFound, "Not Found")
		case errors.Is(startErr, impersonation.ErrConfirmRequired),
			errors.Is(startErr, impersonation.ErrReasonRequired),
			errors.Is(startErr, impersonation.ErrReasonTooLong):
			s.auditImpersonateDenied(r, admin, targetID, reason)
			s.renderError(w, r, http.StatusBadRequest, startErr.Error())
		case errors.Is(startErr, impersonation.ErrNotAdmin),
			errors.Is(startErr, impersonation.ErrNoAdminSession),
			errors.Is(startErr, impersonation.ErrSelf),
			errors.Is(startErr, impersonation.ErrTargetIsAdmin),
			errors.Is(startErr, impersonation.ErrTargetNotFound),
			errors.Is(startErr, impersonation.ErrTargetInactive):
			s.auditImpersonateDenied(r, admin, targetID, reason)
			s.renderError(w, r, http.StatusForbidden, "Forbidden")
		default:
			s.deps.Log.Error("start impersonation", slog.Any("error", startErr))
			s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	if result.Replaced != nil {
		s.writeExtraImpersonationEnd(r, result.Replaced, admin, impersonation.EndReasonReplaced, "web")
	}
	if entry := audit.EntryFromContext(r.Context()); entry != nil {
		actorID := admin.ID
		entry.SetActor(&actorID, admin.Role, admin.Name, admin.Email).
			SetType(audit.TypeAdminImpersonateStart).
			SetTarget("user", strconv.FormatInt(result.Target.ID, 10), result.Target.Email).
			SetResult(audit.ResultOK).
			SetBusiness("impersonation_id", result.Session.ID).
			SetBusiness("target_user_id", result.Target.ID).
			SetBusiness("effective_user_id", result.Target.ID).
			SetBusiness("reason", result.Session.Reason).
			SetBusiness("expires_at", result.Session.ExpiresAt).
			SetBusiness("read_only", true)
	}
	s.writeImpersonationCookie(w, result.Token, result.Session.ExpiresAt)
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func (s *Server) auditImpersonateDenied(r *http.Request, admin *store.User, targetID int64, reason string) {
	entry := audit.EntryFromContext(r.Context())
	if entry == nil {
		return
	}
	actorID := admin.ID
	entry.SetActor(&actorID, admin.Role, admin.Name, admin.Email).
		SetType(audit.TypeAdminImpersonateDenied).
		SetTarget("user", strconv.FormatInt(targetID, 10), "").
		SetResult(audit.ResultDenied).
		SetReason(reason).
		SetBusiness("target_user_id", targetID).
		SetBusiness("effective_user_id", targetID).
		SetBusiness("method", auditRequestMethod(r)).
		SetBusiness("path", auditRequestPath(r))
}

// handleImpersonationStop implements POST /impersonation/stop.
func (s *Server) handleImpersonationStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	state := s.impersonationFrom(r)
	if state == nil {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	raw := s.impersonationCookie(r)
	if raw == "" {
		s.clearImpersonationCookie(w)
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "表单无效")
		return
	}
	csrf := r.PostFormValue("_csrf")
	now := time.Now().Unix()
	result, err := s.deps.Impersonation.Stop(r.Context(), raw, csrf, now)
	if err != nil && !errors.Is(err, impersonation.ErrExpired) {
		switch {
		case errors.Is(err, impersonation.ErrCSRF):
			s.denyImpersonationStop(r, state, "csrf")
			s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		case errors.Is(err, impersonation.ErrNoSession):
			s.clearImpersonationCookie(w)
			http.Redirect(w, r, "/account", http.StatusSeeOther)
		default:
			s.deps.Log.Error("stop impersonation", slog.Any("error", err))
			s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}
	s.clearImpersonationCookie(w)
	if result.Ended {
		active := &impersonation.Active{Session: result.Session}
		if state.Active != nil {
			active.Admin = state.Active.Admin
			active.Target = state.Active.Target
		}
		s.writeImpersonationEnd(r, active, result.EndReason)
	}
	targetID := int64(0)
	if result.Session != nil {
		targetID = result.Session.TargetUserID
	}
	if targetID <= 0 {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/admin/users/"+strconv.FormatInt(targetID, 10)+"/actions", http.StatusSeeOther)
}

// denyImpersonationStop records a rejected stop request.
func (s *Server) denyImpersonationStop(r *http.Request, state *impersonationState, reason string) {
	entry := audit.EntryFromContext(r.Context())
	if entry == nil {
		return
	}
	if admin := s.realSessionUser(r); admin != nil {
		setAuditActor(entry, admin)
	}
	entry.SetType(audit.TypeAdminImpersonateDenied).
		SetResult(audit.ResultDenied).
		SetReason(reason).
		SetBusiness("method", auditRequestMethod(r)).
		SetBusiness("path", auditRequestPath(r))
	if state != nil && state.Active != nil {
		entry.SetBusiness("impersonation_id", state.Active.Session.ID)
		if state.Active.Target != nil {
			entry.SetTarget("user", strconv.FormatInt(state.Active.Target.ID, 10), state.Active.Target.Email)
		}
	}
}
