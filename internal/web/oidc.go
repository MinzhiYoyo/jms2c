package web

import (
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"jms2c/internal/audit"
	"jms2c/internal/oidc"
	"jms2c/internal/store"
)

const (
	oidcStartPerMinute    = 20
	oidcCallbackPerMinute = 20
	oidcBindPerMinute     = 20
)

// oidcLoginProvider is one SSO button on the login page.
type oidcLoginProvider struct {
	ID   string
	Name string
	URL  string
}

// oidcIdentityView is one safe row of the account settings login-method list.
type oidcIdentityView struct {
	ID           int64
	ProviderID   string
	ProviderName string
	Email        string
	CreatedAt    int64
	LastLoginAt  *int64
}

// oidcBindProviderView is one provider the signed-in user can bind.
type oidcBindProviderView struct {
	ID   string
	Name string
}

type oidcSettingsView struct {
	Enabled    bool
	Identities []oidcIdentityView
	Providers  []oidcBindProviderView
}

// adminIdentityView is the read-only identity list on the admin user page.
// Subject, issuer and tokens never leave the store layer.
type adminIdentityView struct {
	ID           int64
	ProviderID   string
	ProviderName string
	Email        string
	CreatedAt    int64
	LastLoginAt  *int64
}

func (s *Server) adminIdentityViews(ctx context.Context, user *store.User) []adminIdentityView {
	if user == nil || user.ID <= 0 {
		return nil
	}
	rows, err := s.deps.Store.Identity().ListByUser(ctx, user.ID)
	if err != nil {
		s.deps.Log.Error("list admin identities", slog.Int64("user_id", user.ID), slog.Any("error", err))
		return nil
	}
	out := make([]adminIdentityView, 0, len(rows))
	for _, identity := range rows {
		out = append(out, adminIdentityView{
			ID:           identity.ID,
			ProviderID:   identity.ProviderID,
			ProviderName: s.oidcProviderName(identity.ProviderID),
			Email:        identity.EmailAtProvider,
			CreatedAt:    identity.CreatedAt,
			LastLoginAt:  identity.LastLoginAt,
		})
	}
	return out
}

func (s *Server) loginOIDCProviders(next string) []oidcLoginProvider {
	mgr := s.deps.OIDC
	if mgr == nil || !mgr.Enabled() {
		return nil
	}
	infos := mgr.Providers()
	out := make([]oidcLoginProvider, 0, len(infos))
	for _, info := range infos {
		target := "/auth/oidc/" + url.PathEscape(info.ID) + "/start"
		if next != "" {
			target += "?next=" + url.QueryEscape(next)
		}
		out = append(out, oidcLoginProvider{ID: info.ID, Name: info.Name, URL: target})
	}
	return out
}

func (s *Server) oidcProviderName(providerID string) string {
	if mgr := s.deps.OIDC; mgr != nil {
		if info, ok := mgr.Provider(providerID); ok {
			return info.Name
		}
	}
	return providerID
}

// applyOIDCSettings fills the "登录方式" section of /account/settings.
func (s *Server) applyOIDCSettings(r *http.Request, data map[string]any) {
	user := s.sessionUser(r)
	mgr := s.deps.OIDC
	view := oidcSettingsView{}
	if user == nil || mgr == nil || !mgr.Enabled() {
		data["OIDC"] = view
		return
	}
	identities, err := mgr.ListIdentities(r.Context(), user.ID)
	if err != nil {
		s.deps.Log.Error("list oidc identities", slog.Int64("user_id", user.ID), slog.Any("error", err))
	}
	bound := make(map[string]struct{}, len(identities))
	view.Identities = make([]oidcIdentityView, 0, len(identities))
	for _, identity := range identities {
		bound[identity.ProviderID] = struct{}{}
		view.Identities = append(view.Identities, oidcIdentityView{
			ID:           identity.ID,
			ProviderID:   identity.ProviderID,
			ProviderName: s.oidcProviderName(identity.ProviderID),
			Email:        identity.EmailAtProvider,
			CreatedAt:    identity.CreatedAt,
			LastLoginAt:  identity.LastLoginAt,
		})
	}
	for _, info := range mgr.Providers() {
		if _, ok := bound[info.ID]; ok {
			continue
		}
		view.Providers = append(view.Providers, oidcBindProviderView{ID: info.ID, Name: info.Name})
	}
	view.Enabled = true
	data["OIDC"] = view
}

// handleOIDC dispatches /auth/oidc/{provider}/start and /callback.
func (s *Server) handleOIDC(w http.ResponseWriter, r *http.Request) {
	// Defense in depth: readOnlyMW already rejects every /auth/oidc/... request
	// inside an impersonation context. Check again before any state is read or
	// written so a bypass cannot mint a state, bind an identity or establish a
	// session for the impersonated user.
	if s.impersonationFrom(r) != nil {
		s.denyReadOnly(r, "read_only")
		s.renderError(w, r, http.StatusForbidden, "Forbidden")
		s.finalizeAuditNow(w, r)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	mgr := s.deps.OIDC
	if mgr == nil || !mgr.Enabled() {
		s.renderError(w, r, http.StatusNotFound, "Page Not Found")
		return
	}
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/auth/oidc/"), "/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[0] == "" {
		s.renderError(w, r, http.StatusNotFound, "Page Not Found")
		return
	}
	providerID, err := url.PathUnescape(parts[0])
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "Page Not Found")
		return
	}
	if _, ok := mgr.Provider(providerID); !ok {
		s.renderError(w, r, http.StatusNotFound, "Page Not Found")
		return
	}
	switch parts[1] {
	case "start":
		s.handleOIDCStart(w, r, providerID)
	case "callback":
		s.handleOIDCCallback(w, r, providerID)
	default:
		s.renderError(w, r, http.StatusNotFound, "Page Not Found")
	}
}

func (s *Server) handleOIDCStart(w http.ResponseWriter, r *http.Request, providerID string) {
	ip := s.deps.Audit.ClientIP(r)
	allowed, retryAfter := s.limiter.Allow("oidc:start:"+ip, oidcStartPerMinute, time.Minute)
	if !allowed {
		s.setRetryAfter(w, retryAfter)
		s.renderError(w, r, http.StatusTooManyRequests, "请求过于频繁，请稍后再试")
		return
	}
	mgr := s.deps.OIDC
	next := normalizeNextParam(r.URL.Query().Get("next"))
	authURL, stateRaw, err := mgr.StartLogin(r.Context(), providerID, next)
	if err != nil {
		s.deps.Log.Warn("oidc start failed", slog.String("provider", providerID), slog.String("reason", oidc.ReasonOf(err)))
		s.renderError(w, r, http.StatusBadGateway, "SSO 暂不可用，请使用密码登录")
		return
	}
	s.writeOIDCStateCookie(w, stateRaw, mgr.StateTTL())
	if entry := audit.EntryFromContext(r.Context()); entry != nil {
		setAuditActor(entry, nil)
		entry.SetType(audit.TypeAuthOIDCStart).
			SetResult(audit.ResultOK).
			SetBusiness("provider", providerID).
			SetBusiness("mode", "login").
			SetBusiness("return_to_present", strings.TrimSpace(next) != "")
	}
	http.Redirect(w, r, authURL, http.StatusSeeOther)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request, providerID string) {
	cookieState := s.oidcStateCookie(r)
	// The callback is one-shot: clear the state cookie before any response is
	// written. A deferred Set-Cookie would be lost once a branch calls
	// WriteHeader or starts the MFA challenge.
	s.clearOIDCStateCookie(w)
	ip := s.deps.Audit.ClientIP(r)
	allowed, retryAfter := s.limiter.Allow("oidc:callback:"+ip, oidcCallbackPerMinute, time.Minute)
	if !allowed {
		s.setRetryAfter(w, retryAfter)
		s.renderError(w, r, http.StatusTooManyRequests, "请求过于频繁，请稍后再试")
		return
	}
	mgr := s.deps.OIDC
	query := r.URL.Query()
	code := query.Get("code")
	stateRaw := query.Get("state")

	mode := store.OIDCStateModeLogin
	if stateRaw != "" {
		sum := sha256.Sum256([]byte(stateRaw))
		if row, err := s.deps.Store.Identity().GetState(r.Context(), sum[:]); err == nil && row != nil {
			mode = row.Mode
		}
	}

	if mode == store.OIDCStateModeBind {
		user := s.sessionUser(r)
		if user == nil {
			err := oidc.ErrStateInvalid
			s.auditOIDCDenied(r, providerID, "bind", err)
			s.renderError(w, r, http.StatusBadRequest, "无法通过 SSO 登录，请使用密码登录或联系管理员")
			return
		}
		result, err := mgr.FinishBind(r.Context(), user.ID, providerID, code, stateRaw, cookieState)
		if err != nil {
			s.auditOIDCDenied(r, providerID, "bind", err)
			s.renderError(w, r, oidcErrorStatus(err), "无法通过 SSO 登录，请使用密码登录或联系管理员")
			return
		}
		s.auditOIDCBind(r, user, result, false)
		s.enqueueAccountMail(r.Context(), user.Email, "security_oidc_bound", map[string]any{
			"user_name":     user.Name,
			"provider_name": s.oidcProviderName(providerID),
			"bound_at":      time.Now().Format("2006-01-02 15:04:05"),
			"settings_url":  s.deps.Config.PublicURL("/account/settings"),
		})
		http.Redirect(w, r, "/account/settings?message=登录方式已绑定", http.StatusSeeOther)
		return
	}

	result, err := mgr.FinishLogin(r.Context(), providerID, code, stateRaw, cookieState)
	if err != nil {
		s.auditOIDCDenied(r, providerID, "login", err)
		s.renderError(w, r, oidcErrorStatus(err), "无法通过 SSO 登录，请使用密码登录或联系管理员")
		return
	}
	localMFA, err := s.localMFARequired(r, result.User)
	if err != nil {
		s.deps.Log.Error("load mfa status after oidc", slog.Any("error", err))
		s.auditOIDCDenied(r, providerID, "login", err)
		s.renderError(w, r, http.StatusInternalServerError, "无法通过 SSO 登录，请使用密码登录或联系管理员")
		return
	}
	mfaRequired := result.MFARequired || localMFA
	s.auditOIDCSuccess(r, providerID, result, mfaRequired)
	if result.BoundNow {
		s.auditOIDCBind(r, result.User, result, true)
		s.enqueueAccountMail(r.Context(), result.User.Email, "security_oidc_bound", map[string]any{
			"user_name":     result.User.Name,
			"provider_name": s.oidcProviderName(providerID),
			"bound_at":      time.Now().Format("2006-01-02 15:04:05"),
			"settings_url":  s.deps.Config.PublicURL("/account/settings"),
		})
	}

	if mfaRequired {
		if s.startMFAChallenge(w, r, result.User, false, result.ReturnTo) {
			return
		}
	}

	ctx := r.Context()
	_ = s.sessions.Destroy(ctx, s.sessionFromCookie(r))
	_ = s.deps.Store.Users().TouchLogin(ctx, result.User.ID)
	rawIP := s.deps.Audit.ClientIP(r)
	raw, sess, err := s.sessions.Create(ctx, result.User.ID, false, s.deps.Audit.HashIP(rawIP), r.UserAgent())
	if err != nil {
		s.deps.Log.Error("create session after oidc", slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	s.sessions.WriteCookie(w, raw, false, sess.ExpiresAt)
	s.writeExtraAudit(r, func(entry *audit.Entry) {
		setAuditActor(entry, result.User)
		entry.SetType(audit.TypeAuthLogin).
			SetTarget("user", strconv.FormatInt(result.User.ID, 10), result.User.Email).
			SetResult(audit.ResultOK).
			SetBusiness("remember", false).
			SetBusiness("method", "oidc").
			SetBusiness("provider", providerID)
	})
	http.Redirect(w, r, s.safeNext(result.ReturnTo, result.User), http.StatusSeeOther)
}

// localMFARequired is the web-side safety net when the manager was built
// without an MFARequired callback. A store error is returned to the caller so
// the login fails closed instead of skipping the second factor.
func (s *Server) localMFARequired(r *http.Request, user *store.User) (bool, error) {
	svc := s.mfaService()
	if svc == nil || !svc.Enabled() || user == nil {
		return false, nil
	}
	status, err := svc.Status(r.Context(), user.ID)
	if err != nil {
		return false, err
	}
	return status.Enabled, nil
}

func (s *Server) auditOIDCSuccess(r *http.Request, providerID string, result oidc.Result, mfaRequired bool) {
	entry := audit.EntryFromContext(r.Context())
	if entry == nil || result.User == nil {
		return
	}
	setAuditActor(entry, result.User)
	identityID := int64(0)
	if result.Identity != nil {
		identityID = result.Identity.ID
	}
	entry.SetType(audit.TypeAuthOIDCSuccess).
		SetTarget("user", strconv.FormatInt(result.User.ID, 10), result.User.Email).
		SetResult(audit.ResultOK).
		SetBusiness("identity_id", identityID).
		SetBusiness("provider", providerID).
		SetBusiness("auto_bind", result.BoundNow).
		SetBusiness("mfa_required", mfaRequired)
}

func (s *Server) auditOIDCBind(r *http.Request, user *store.User, result oidc.Result, auto bool) {
	if user == nil {
		return
	}
	identityID := int64(0)
	providerID := ""
	domain := ""
	if result.Identity != nil {
		identityID = result.Identity.ID
		providerID = result.Identity.ProviderID
		domain = oidc.DomainOfEmail(result.Identity.EmailAtProvider)
	}
	apply := func(entry *audit.Entry) {
		setAuditActor(entry, user)
		entry.SetType(audit.TypeAuthOIDCBind).
			SetTarget("user", strconv.FormatInt(user.ID, 10), user.Email).
			SetResult(audit.ResultOK).
			SetBusiness("identity_id", identityID).
			SetBusiness("provider", providerID).
			SetBusiness("auto", auto).
			SetBusiness("email_domain", domain)
	}
	if entry := audit.EntryFromContext(r.Context()); entry != nil && entry.AuditType == "" {
		apply(entry)
	} else {
		s.writeExtraAudit(r, apply)
	}
}

func (s *Server) auditOIDCDenied(r *http.Request, providerID, mode string, err error) {
	reason := oidc.ReasonOf(err)
	if reason == "" {
		reason = "internal"
	}
	entry := audit.EntryFromContext(r.Context())
	if entry == nil {
		return
	}
	actor := s.sessionUser(r)
	if actor == nil {
		setAuditActor(entry, nil)
	} else {
		setAuditActor(entry, actor)
	}
	auditType := audit.TypeAuthOIDCDenied
	if reason == "internal" {
		auditType = audit.TypeAuthOIDCFailed
	}
	entry.SetType(auditType).
		SetResult(audit.ResultDenied).
		SetReason(reason).
		SetBusiness("provider", providerID).
		SetBusiness("mode", mode)
	if hash, domain, ok := oidc.AuditEmail(err); ok {
		entry.SetBusiness("email_hash", hash)
		entry.SetBusiness("email_domain", domain)
	}
	s.deps.Log.Warn("oidc callback denied",
		slog.String("provider", providerID),
		slog.String("mode", mode),
		slog.String("reason", reason))
}

func oidcErrorStatus(err error) int {
	switch {
	case errors.Is(err, oidc.ErrStateInvalid),
		errors.Is(err, oidc.ErrStateExpired),
		errors.Is(err, oidc.ErrStateReplayed),
		errors.Is(err, oidc.ErrCookieMismatch):
		return http.StatusBadRequest
	case errors.Is(err, oidc.ErrDiscovery), errors.Is(err, oidc.ErrCodeExchange):
		return http.StatusBadGateway
	case errors.Is(err, oidc.ErrTokenInvalid):
		return http.StatusUnauthorized
	case errors.Is(err, oidc.ErrIdentityConflict):
		return http.StatusConflict
	case errors.Is(err, oidc.ErrEmailUnverified),
		errors.Is(err, oidc.ErrNoUser),
		errors.Is(err, oidc.ErrUserInactive),
		errors.Is(err, oidc.ErrBindingRequired):
		return http.StatusForbidden
	case errors.Is(err, oidc.ErrProviderNotFound):
		return http.StatusNotFound
	default:
		return http.StatusInternalServerError
	}
}

// ---------------------------------------------------------------------------
// Accounts: bind and unbind
// ---------------------------------------------------------------------------

// handleAccountIdentityAction handles:
//
//	POST /account/settings/identities/{provider}/bind
//	POST /account/settings/identities/{id}/unbind
func (s *Server) handleAccountIdentityAction(w http.ResponseWriter, r *http.Request) {
	mgr := s.deps.OIDC
	if mgr == nil || !mgr.Enabled() {
		s.renderError(w, r, http.StatusNotFound, "Page Not Found")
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
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/account/settings/identities/"), "/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[0] == "" {
		s.renderError(w, r, http.StatusNotFound, "Page Not Found")
		return
	}
	switch parts[1] {
	case "bind":
		s.handleAccountIdentityBind(w, r, user, mgr, parts[0])
	case "unbind":
		s.handleAccountIdentityUnbind(w, r, user, mgr, parts[0])
	default:
		s.renderError(w, r, http.StatusNotFound, "Page Not Found")
	}
}

func (s *Server) handleAccountIdentityBind(w http.ResponseWriter, r *http.Request, user *store.User, mgr *oidc.Manager, providerID string) {
	if _, ok := mgr.Provider(providerID); !ok {
		s.renderError(w, r, http.StatusNotFound, "Page Not Found")
		return
	}
	ip := s.deps.Audit.ClientIP(r)
	allowed, retryAfter := s.limiter.Allow("oidc:bind:"+ip, oidcBindPerMinute, time.Minute)
	if !allowed {
		s.setRetryAfter(w, retryAfter)
		s.renderError(w, r, http.StatusTooManyRequests, "请求过于频繁，请稍后再试")
		return
	}
	if !s.deps.Auth.Authenticate(user, r.PostFormValue("password")) {
		s.renderAccountSettingsWith(w, r, http.StatusUnauthorized, "当前密码错误", nil)
		return
	}
	authURL, stateRaw, err := mgr.StartBind(r.Context(), user.ID, providerID, "/account/settings")
	if err != nil {
		switch {
		case errors.Is(err, oidc.ErrIdentityConflict):
			s.renderAccountSettingsWith(w, r, http.StatusConflict, "该登录方式已绑定", nil)
		case errors.Is(err, oidc.ErrUserInactive):
			s.renderAccountSettingsWith(w, r, http.StatusForbidden, "当前账号不能绑定登录方式", nil)
		default:
			s.deps.Log.Warn("oidc bind start failed", slog.String("provider", providerID), slog.String("reason", oidc.ReasonOf(err)))
			s.renderError(w, r, http.StatusBadGateway, "SSO 暂不可用，请稍后再试")
		}
		return
	}
	s.writeOIDCStateCookie(w, stateRaw, mgr.StateTTL())
	if entry := audit.EntryFromContext(r.Context()); entry != nil {
		setAuditActor(entry, user)
		entry.SetType(audit.TypeAuthOIDCStart).
			SetTarget("user", strconv.FormatInt(user.ID, 10), user.Email).
			SetResult(audit.ResultOK).
			SetBusiness("provider", providerID).
			SetBusiness("mode", "bind")
	}
	http.Redirect(w, r, authURL, http.StatusSeeOther)
}

func (s *Server) handleAccountIdentityUnbind(w http.ResponseWriter, r *http.Request, user *store.User, mgr *oidc.Manager, rawID string) {
	identityID, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || identityID <= 0 {
		s.renderError(w, r, http.StatusNotFound, "Page Not Found")
		return
	}
	if !s.deps.Auth.Authenticate(user, r.PostFormValue("password")) {
		s.renderAccountSettingsWith(w, r, http.StatusUnauthorized, "当前密码错误", nil)
		return
	}
	identity, err := mgr.Unbind(r.Context(), user.ID, identityID)
	if err != nil {
		if errors.Is(err, oidc.ErrIdentityNotFound) {
			s.renderError(w, r, http.StatusNotFound, "Not Found")
			return
		}
		s.deps.Log.Error("unbind identity", slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	if entry := audit.EntryFromContext(r.Context()); entry != nil {
		setAuditActor(entry, user)
		entry.SetType(audit.TypeAuthOIDCUnbind).
			SetTarget("user", strconv.FormatInt(user.ID, 10), user.Email).
			SetResult(audit.ResultOK).
			SetBusiness("identity_id", identity.ID).
			SetBusiness("provider", identity.ProviderID)
	}
	s.enqueueAccountMail(r.Context(), user.Email, "security_oidc_unbound", map[string]any{
		"user_name":     user.Name,
		"provider_name": s.oidcProviderName(identity.ProviderID),
		"unbound_at":    time.Now().Format("2006-01-02 15:04:05"),
		"settings_url":  s.deps.Config.PublicURL("/account/settings"),
	})
	http.Redirect(w, r, "/account/settings?message=登录方式已解绑", http.StatusSeeOther)
}

// handleAdminIdentityUnbind implements
// POST /admin/users/{id}/identities/{identityID}/unbind. The caller has already
// validated CSRF and loaded target/actor.
func (s *Server) handleAdminIdentityUnbind(w http.ResponseWriter, r *http.Request, target, actor *store.User, parts []string) {
	if target == nil || actor == nil || !actor.IsAdmin() || len(parts) != 3 || parts[2] != "unbind" {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	if r.PostFormValue("confirm") != "1" {
		s.renderError(w, r, http.StatusBadRequest, "请二次确认解绑操作")
		return
	}
	identityID, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || identityID <= 0 {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	identity, err := s.deps.Store.Identity().GetByID(r.Context(), identityID)
	if err != nil || identity.UserID != target.ID {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	if err := s.deps.Store.Identity().DeleteIdentity(r.Context(), identityID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.renderError(w, r, http.StatusNotFound, "Not Found")
			return
		}
		s.deps.Log.Error("admin unbind identity", slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	if entry := audit.EntryFromContext(r.Context()); entry != nil {
		setAuditActor(entry, actor)
		entry.SetType(audit.TypeAdminOIDCUnbind).
			SetTarget("user", strconv.FormatInt(target.ID, 10), target.Email).
			SetResult(audit.ResultOK).
			SetBusiness("target_user_id", target.ID).
			SetBusiness("identity_id", identity.ID).
			SetBusiness("provider", identity.ProviderID)
	}
	s.enqueueAccountMail(r.Context(), target.Email, "security_oidc_unbound", map[string]any{
		"user_name":     target.Name,
		"provider_name": s.oidcProviderName(identity.ProviderID),
		"unbound_at":    time.Now().Format("2006-01-02 15:04:05"),
		"settings_url":  s.deps.Config.PublicURL("/account/settings"),
	})
	http.Redirect(w, r, "/admin/users/"+strconv.FormatInt(target.ID, 10)+"/actions?message=登录方式已解绑", http.StatusSeeOther)
}

// ---------------------------------------------------------------------------
// State cookie
// ---------------------------------------------------------------------------

func (s *Server) oidcStateCookie(r *http.Request) string {
	if s.deps.OIDC == nil {
		return ""
	}
	c, err := r.Cookie(s.deps.OIDC.StateCookieName())
	if err != nil {
		return ""
	}
	return c.Value
}

func (s *Server) writeOIDCStateCookie(w http.ResponseWriter, state string, ttl time.Duration) {
	if s.deps.OIDC == nil {
		return
	}
	maxAge := int(ttl.Seconds())
	if maxAge < 1 {
		maxAge = 1
	}
	http.SetCookie(w, &http.Cookie{
		Name:     s.deps.OIDC.StateCookieName(),
		Value:    state,
		Path:     "/",
		Expires:  time.Now().Add(ttl).UTC(),
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   s.deps.Config.Server.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearOIDCStateCookie(w http.ResponseWriter) {
	if s.deps.OIDC == nil {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     s.deps.OIDC.StateCookieName(),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
		HttpOnly: true,
		Secure:   s.deps.Config.Server.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}
