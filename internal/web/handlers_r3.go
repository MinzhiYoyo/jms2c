package web

import (
	"encoding/json"
	"errors"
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
// R3 login and logout
// ---------------------------------------------------------------------------

// handleLogin implements email + password login. R3 removed remember-me, MFA,
// OIDC and registration flows: the only choices are the two credential fields.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		// A signed-in user has no login form; send them to their overview so the
		// auth shell never renders inside the application header.
		if user := s.sessionUser(r); user != nil {
			target := "/account"
			if user.IsAdmin() {
				target = "/admin"
			}
			http.Redirect(w, r, target, http.StatusSeeOther)
			return
		}
		s.renderLogin(w, r, http.StatusOK, "", "")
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
		s.renderError(w, r, http.StatusBadRequest, "Invalid form")
		return
	}
	if email == "" || r.PostFormValue("password") == "" {
		s.renderLogin(w, r, http.StatusUnauthorized, "邮箱或密码错误", "")
		return
	}
	password := r.PostFormValue("password")
	nextParam := normalizeNextParam(r.PostFormValue("next"))

	rawIP := s.deps.Audit.ClientIP(r)
	ipHash := s.deps.Audit.HashIP(rawIP)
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
			s.finishLoginFailure(w, r, limitKey, nextParam, "unknown_user")
			return
		}
		s.deps.Log.Error("login db error", slog.Any("error", err))
		s.finishLoginFailure(w, r, limitKey, nextParam, "lookup_error")
		return
	}
	if user == nil || !user.IsActive() {
		_ = s.deps.Auth.Authenticate(nil, password)
		s.finishLoginFailure(w, r, limitKey, nextParam, "inactive")
		return
	}
	if !s.deps.Auth.Authenticate(user, password) {
		s.finishLoginFailure(w, r, limitKey, nextParam, "password")
		return
	}

	s.limiter.Reset(limitKey)
	ctx := r.Context()
	_ = s.deps.Store.Users().TouchLogin(ctx, user.ID)
	_ = s.sessions.Destroy(ctx, s.sessionFromCookie(r))
	raw, sess, err := s.sessions.Create(ctx, user.ID, false, ipHash, r.UserAgent())
	if err != nil {
		s.deps.Log.Error("create session", slog.Any("error", err))
		s.writeAuditEvent(r, nil, audit.EventAuthLogin, "", "", "", audit.ResultFailure, "session_error", http.StatusInternalServerError, nil)
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	s.sessions.WriteCookie(w, raw, false, sess.ExpiresAt)
	s.writeAuditEvent(r, user, audit.EventAuthLogin, "user", strconv.FormatInt(user.ID, 10), user.Email,
		audit.ResultSuccess, "", http.StatusSeeOther, nil)

	http.Redirect(w, r, s.safeNext(nextParam, user), http.StatusSeeOther)
}

// finishLoginFailure keeps the response identical for every failure cause and
// writes an auth.login failure row without an email or target.
func (s *Server) finishLoginFailure(w http.ResponseWriter, r *http.Request, limitKey, next, reason string) {
	_, retryAfter := s.limiter.RecordFailure(limitKey,
		s.deps.Config.Security.Login.LockAfter,
		time.Duration(s.deps.Config.Security.Login.LockMinutes)*time.Minute)
	if retryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
		s.renderError(w, r, http.StatusTooManyRequests, "请求过于频繁，请稍后重试")
		return
	}
	// A failed login is an anonymous event: no actor and no target, so the
	// submitted email never reaches audit_logs.
	s.writeAuditEvent(r, nil, audit.EventAuthLogin, "", "", "", audit.ResultFailure, reason, http.StatusUnauthorized, nil)
	s.renderLogin(w, r, http.StatusUnauthorized, "邮箱或密码错误", next)
}

func (s *Server) renderLogin(w http.ResponseWriter, r *http.Request, status int, errMsg, next string) {
	if next == "" {
		next = normalizeNextParam(r.URL.Query().Get("next"))
	}
	s.renderStatus(w, r, "jms_login.html", status, map[string]any{
		"Title":    "登录",
		"Message":  r.URL.Query().Get("message"),
		"Error":    errMsg,
		"Next":     next,
		"AuthPage": true,
	})
}

// handleLogoutR3 ends the server-side session and returns to the login page.
func (s *Server) handleLogoutR3(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.csrfValid(r) {
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	_ = s.sessions.Destroy(r.Context(), s.sessionFromCookie(r))
	s.sessions.ClearCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ---------------------------------------------------------------------------
// Shared R3 audit helpers
// ---------------------------------------------------------------------------

// writeAuditEvent appends one critical-event row with the request context. It
// bypasses the request-state single-write guard so a handler can record both a
// business change and a follow-up apply failure.
func (s *Server) writeAuditEvent(r *http.Request, actor *store.User, auditType, targetType, targetID, targetLabel, result, reason string, status int, business map[string]any) {
	if s.deps.Audit == nil || strings.TrimSpace(auditType) == "" {
		return
	}
	requestID, _ := r.Context().Value(ctxRequestID{}).(string)
	ip, source := s.clientIP(r)
	entry := audit.NewEntry(r, requestID, ip, source)
	entry.SetType(auditType).
		SetTarget(targetType, targetID, targetLabel).
		SetResult(result)
	if reason != "" {
		entry.SetReason(reason)
	}
	setAuditActor(entry, actor)
	for key, value := range business {
		entry.SetBusiness(key, value)
	}
	entry.Finalize(status, 0, 0)
	if err := s.deps.Audit.WriteEntry(r.Context(), entry); err != nil {
		s.deps.Log.Error("audit write failed",
			slog.String("request_id", requestID),
			slog.String("audit_type", auditType),
			slog.Any("error", err),
		)
	}
}

// prettyJSON indents an audit detail document. Invalid JSON is returned as-is
// and escaped by html/template.
func prettyJSON(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var value any
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		return raw
	}
	out, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return raw
	}
	return string(out)
}

// ---------------------------------------------------------------------------
// Audit display labels
// ---------------------------------------------------------------------------

func auditActionLabel(action string) string {
	switch action {
	case audit.EventAuthLogin:
		return "登录"
	case audit.EventAccountPasswordChange:
		return "修改密码"
	case audit.EventAccountPasswordReset:
		return "重置密码"
	case audit.TypeAccountNotificationsChange:
		return "通知设置"
	case audit.EventAdminUserCreate:
		return "创建用户"
	case audit.EventAdminUserDisable:
		return "禁用账号"
	case audit.EventAdminUserEnable:
		return "启用账号"
	case audit.EventAdminUserEmailChange:
		return "修改邮箱"
	case audit.EventLinkRotate:
		return "重置链接"
	case audit.EventDownloadSuccess:
		return "下载成功"
	case audit.EventDownloadDenied:
		return "下载拒绝"
	case audit.EventDownloadFailed:
		return "下载失败"
	case audit.EventJobManualRun:
		return "手动运行"
	case audit.EventJobScheduleChange:
		return "调度变更"
	case audit.EventJobScheduleApplyFailed:
		return "调度应用失败"
	case audit.EventJobUpstreamFetch:
		return "上游抓取"
	case audit.EventJobArtifactPublish:
		return "产物发布"
	case audit.EventMailFailed:
		return "邮件失败"
	case audit.EventMailResend:
		return "邮件重发"
	case audit.EventMailDelete:
		return "邮件删除"
	case audit.EventMailSuppressionClear:
		return "解除抑制"
	case audit.EventCLICommand:
		return "CLI 命令"
	default:
		return "其他"
	}
}

func auditTargetLabel(targetType string) string {
	switch strings.TrimSpace(targetType) {
	case "user":
		return "用户"
	case "link":
		return "链接"
	case "artifact":
		return "产物"
	case "job":
		return "任务"
	case "email":
		return "邮件"
	case "upstream":
		return "上游"
	case "system":
		return "系统"
	case "audit":
		return "审计"
	case "":
		return "—"
	default:
		return targetType
	}
}

func auditResultLabel(result string) string {
	switch audit.CanonicalResult(strings.TrimSpace(result)) {
	case audit.ResultSuccess:
		return "成功"
	case audit.ResultDenied:
		return "拒绝"
	case audit.ResultFailure:
		return "失败"
	case "skipped":
		return "跳过"
	case "":
		return "—"
	default:
		return result
	}
}

func auditResultTone(result string) string {
	switch audit.CanonicalResult(strings.TrimSpace(result)) {
	case audit.ResultSuccess:
		return "success"
	case audit.ResultDenied, audit.ResultFailure:
		return "danger"
	case "skipped":
		return "warning"
	default:
		return "neutral"
	}
}

func auditReasonLabel(reason string) string {
	switch strings.TrimSpace(reason) {
	case "unknown_user":
		return "账号不存在"
	case "password":
		return "密码错误"
	case "inactive":
		return "账号不可用"
	case "lookup_error":
		return "查询失败"
	case "session_error":
		return "会话创建失败"
	case "email_conflict":
		return "邮箱已被使用"
	case "user_limit":
		return "普通用户数量已达上限"
	case "not_regular_user":
		return "目标不是普通用户"
	case "invalid_state":
		return "账号状态不允许该操作"
	case "invalid_email":
		return "邮箱格式无效"
	case "invalid_cron":
		return "Cron 无效"
	case "unknown_job":
		return "任务不存在"
	case "revision_conflict":
		return "计划已被修改"
	case "apply_failed":
		return "调度应用失败"
	case "db_error", "store_error":
		return "数据库错误"
	case "csrf":
		return "CSRF 校验失败"
	case "suppressed":
		return "收件人已被抑制"
	case "not_failed":
		return "邮件不是失败状态"
	default:
		return reasonLabel(reason)
	}
}
