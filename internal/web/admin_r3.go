package web

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"jms2c/internal/account"
	"jms2c/internal/audit"
	"jms2c/internal/auth"
	"jms2c/internal/mail"
	"jms2c/internal/parser"
	"jms2c/internal/store"
)

const (
	// maxRegularUsers mirrors account.maxRegularUsers; the page states the cap
	// even before the service rejects an eleventh account.
	maxRegularUsers   = 10
	adminMailPageSize = 50
	// adminMailScanLimit bounds the in-memory merge of failed and pending rows.
	adminMailScanLimit = 5000
)

// adminUserView is one row of the overview user table plus its read-only dialog.
type adminUserView struct {
	User        *store.User
	Links       []adminLinkView
	StatusLabel string
	StatusTone  string
}

// adminTrafficView is one job's subscription traffic snapshot.
type adminTrafficView struct {
	JobName        string
	ArtifactSlug   string
	HasData        bool
	NextReset      int64
	SnapshotAt     int64
	UsedBytes      int64
	TotalBytes     int64
	RemainingBytes int64
	UsedText       string
	RemainingText  string
}

// adminMailView is one failed or waiting-retry outbox row.
type adminMailView struct {
	Email         store.Email
	StatusLabel   string
	StatusTone    string
	Suppressed    bool
	SuppressionID int64
	FailedAt      int64
}

// handleAdminR3 renders the four-block overview.
func (s *Server) handleAdminR3(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	users, err := s.deps.Store.Users().ListRegularUsers(ctx)
	if err != nil {
		s.deps.Log.Error("list regular users", slog.Any("error", err))
	}
	arts := s.allArtifacts(ctx)
	userRows := make([]adminUserView, 0, len(users))
	for i := range users {
		user := &users[i]
		userRows = append(userRows, adminUserView{
			User:        user,
			Links:       s.r3LinksFor(ctx, user, arts),
			StatusLabel: userStatusLabel(user),
			StatusTone:  statusTone(user.Status),
		})
	}

	mails, mailTotal, mailPage, mailPagination := s.adminMailPage(r)
	data := map[string]any{
		"Title":            "概览",
		"Message":          r.URL.Query().Get("message"),
		"Users":            userRows,
		"UserCount":        len(userRows),
		"UserLimit":        maxRegularUsers,
		"Traffic":          s.adminTrafficRows(ctx),
		"Nodes":            s.adminNodesView(ctx, r.URL.Query().Get("nodes_job")),
		"Emails":           mails,
		"EmailTotal":       mailTotal,
		"EmailPage":        mailPage,
		"EmailPagination":  mailPagination,
		"SMTPConfigured":   s.deps.Config.SMTPConfigured(),
		"Now":              time.Now().Unix(),
		"ArtifactCount":    len(arts),
		"SourceConfigured": s.deps.SingleLinks != nil,
	}
	s.renderAdminR3(w, r, http.StatusOK, data)
}

// renderAdminR3 merges overview defaults into data and renders the page. POST
// handlers reuse it for 409/400 errors and the one-time password dialog.
func (s *Server) renderAdminR3(w http.ResponseWriter, r *http.Request, status int, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	ctx := r.Context()
	if _, ok := data["Users"]; !ok {
		users, err := s.deps.Store.Users().ListRegularUsers(ctx)
		if err != nil {
			s.deps.Log.Error("list regular users", slog.Any("error", err))
		}
		arts := s.allArtifacts(ctx)
		rows := make([]adminUserView, 0, len(users))
		for i := range users {
			user := &users[i]
			rows = append(rows, adminUserView{
				User:        user,
				Links:       s.r3LinksFor(ctx, user, arts),
				StatusLabel: userStatusLabel(user),
				StatusTone:  statusTone(user.Status),
			})
		}
		data["Users"] = rows
		data["UserCount"] = len(rows)
	}
	if _, ok := data["UserLimit"]; !ok {
		data["UserLimit"] = maxRegularUsers
	}
	if _, ok := data["Traffic"]; !ok {
		data["Traffic"] = s.adminTrafficRows(ctx)
	}
	if _, ok := data["Nodes"]; !ok {
		data["Nodes"] = s.adminNodesView(ctx, r.URL.Query().Get("nodes_job"))
	}
	if _, ok := data["Emails"]; !ok {
		rows, total, page, pagination := s.adminMailPage(r)
		data["Emails"] = rows
		data["EmailTotal"] = total
		data["EmailPage"] = page
		data["EmailPagination"] = pagination
	}
	if _, ok := data["SMTPConfigured"]; !ok {
		data["SMTPConfigured"] = s.deps.Config.SMTPConfigured()
	}
	if _, ok := data["Now"]; !ok {
		data["Now"] = time.Now().Unix()
	}
	data["Title"] = "概览"
	if _, ok := data["Message"]; !ok {
		data["Message"] = r.URL.Query().Get("message")
	}
	s.renderStatus(w, r, "jms_admin.html", status, data)
}

func (s *Server) allArtifacts(ctx context.Context) []store.Artifact {
	arts, err := s.deps.Store.Artifacts().List(ctx)
	if err != nil {
		s.deps.Log.Error("list artifacts", slog.Any("error", err))
		return nil
	}
	return arts
}

// adminNodesView adds the artifact column when more than one artifact exists.
func (s *Server) adminNodesView(ctx context.Context, selected string) nodeInventoryView {
	view := s.adminNodeInventory(ctx, selected)
	if len(s.allArtifacts(ctx)) > 1 {
		view.ShowArtifact = true
	}
	return view
}

// r3LinksFor builds the artifact URLs derived from the user's single token.
func (s *Server) r3LinksFor(_ context.Context, user *store.User, arts []store.Artifact) []adminLinkView {
	if s.deps.SingleLinks == nil || user == nil {
		return nil
	}
	token := s.deps.SingleLinks.TokenForUser(user)
	if token == "" {
		return nil
	}
	out := make([]adminLinkView, 0, len(arts))
	for _, art := range arts {
		if strings.TrimSpace(art.Slug) == "" {
			continue
		}
		out = append(out, adminLinkView{
			Artifact: art,
			URL:      s.deps.Config.PublicURL("/d/" + url.PathEscape(token) + "/" + url.PathEscape(art.Slug)),
		})
	}
	return out
}

func userStatusLabel(user *store.User) string {
	switch {
	case user == nil:
		return ""
	case user.Status == "active":
		return "正常"
	case user.Status == "disabled":
		return "禁用"
	default:
		return statusLabel(user.Status)
	}
}

// ---------------------------------------------------------------------------
// User creation and actions
// ---------------------------------------------------------------------------

func (s *Server) handleAdminUserCreateR3(w http.ResponseWriter, r *http.Request) {
	if !s.csrfValid(r) {
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid form")
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.PostFormValue("email")))
	name := strings.TrimSpace(r.PostFormValue("name"))
	password := r.PostFormValue("password")
	if !validEmail(email) || len(email) > maxEmailLen || name == "" || len([]rune(name)) > 80 {
		s.renderAdminR3(w, r, http.StatusBadRequest, map[string]any{"Error": "邮箱或姓名无效"})
		return
	}
	if err := auth.ValidatePassword(password); err != nil {
		s.renderAdminR3(w, r, http.StatusBadRequest, map[string]any{"Error": err.Error()})
		return
	}

	actor := s.sessionUser(r)
	created, err := s.deps.Account.CreateUser(r.Context(), actor.ID, email, name, password)
	if err != nil {
		switch {
		case errors.Is(err, account.ErrEmailConflict):
			s.renderAdminR3(w, r, http.StatusConflict, map[string]any{"Error": "邮箱已存在"})
		case errors.Is(err, account.ErrUserLimit):
			s.renderAdminR3(w, r, http.StatusConflict, map[string]any{"Error": account.ErrUserLimit.Error()})
		case errors.Is(err, account.ErrInvalidEmail):
			s.renderAdminR3(w, r, http.StatusBadRequest, map[string]any{"Error": "邮箱格式无效"})
		default:
			s.deps.Log.Error("create user", slog.Any("error", err))
			s.renderAdminR3(w, r, http.StatusInternalServerError, map[string]any{"Error": "创建用户失败"})
		}
		return
	}
	s.enqueueSecurityMail(r.Context(), created.Email, "account_created", map[string]any{
		"user_name": created.Name,
		"email":     created.Email,
		"login_url": s.deps.Config.PublicURL("/login"),
	})
	http.Redirect(w, r, "/admin?message=用户已创建", http.StatusSeeOther)
}

func (s *Server) handleAdminUserPasswordR3(w http.ResponseWriter, r *http.Request) {
	target, ok := s.adminRegularTarget(w, r)
	if !ok {
		return
	}
	if !s.csrfValid(r) {
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	actor := s.sessionUser(r)
	plain, err := s.deps.Account.ResetPassword(r.Context(), actor.ID, target.ID)
	if err != nil {
		s.writeAuditEvent(r, actor, audit.EventAccountPasswordReset, "user", strconv.FormatInt(target.ID, 10), target.Email,
			audit.ResultFailure, "store_error", http.StatusInternalServerError, nil)
		s.deps.Log.Error("reset user password", slog.Any("error", err))
		s.renderAdminR3(w, r, http.StatusInternalServerError, map[string]any{"Error": "重置密码失败"})
		return
	}
	s.enqueueSecurityMail(r.Context(), target.Email, "password_reset", map[string]any{
		"user_name": target.Name,
		"reset_at":  time.Now().Format("2006-01-02 15:04:05"),
	})
	s.renderAdminR3(w, r, http.StatusOK, map[string]any{
		"OneTimePassword": plain,
		"OneTimeEmail":    target.Email,
		"OneTimeUserID":   target.ID,
		"Message":         "密码已重置；关闭弹窗后无法再次查看。",
	})
}

func (s *Server) handleAdminUserLinkRotateR3(w http.ResponseWriter, r *http.Request) {
	target, ok := s.adminRegularTarget(w, r)
	if !ok {
		return
	}
	if !s.csrfValid(r) {
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	actor := s.sessionUser(r)
	if s.deps.SingleLinks == nil {
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	if err := s.deps.SingleLinks.Rotate(r.Context(), actor.ID, target.ID); err != nil {
		s.deps.Log.Error("rotate user link", slog.Any("error", err))
		s.renderAdminR3(w, r, http.StatusInternalServerError, map[string]any{"Error": "重置链接失败"})
		return
	}
	s.enqueueSecurityMail(r.Context(), target.Email, "link_rotated", map[string]any{
		"user_name":   target.Name,
		"rotated_at":  time.Now().Format("2006-01-02 15:04:05"),
		"account_url": s.deps.Config.PublicURL("/account"),
	})
	http.Redirect(w, r, "/admin?message=链接已重置，旧链接已失效", http.StatusSeeOther)
}

func (s *Server) handleAdminUserDisableR3(w http.ResponseWriter, r *http.Request) {
	s.changeAdminUserStatus(w, r, false)
}

func (s *Server) handleAdminUserEnableR3(w http.ResponseWriter, r *http.Request) {
	s.changeAdminUserStatus(w, r, true)
}

func (s *Server) changeAdminUserStatus(w http.ResponseWriter, r *http.Request, enable bool) {
	target, ok := s.adminRegularTarget(w, r)
	if !ok {
		return
	}
	if !s.csrfValid(r) {
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	actor := s.sessionUser(r)
	event := audit.EventAdminUserDisable
	if enable {
		event = audit.EventAdminUserEnable
	}
	want := "active"
	if enable {
		want = "disabled"
	}
	if target.Status != want {
		s.writeAuditEvent(r, actor, event, "user", strconv.FormatInt(target.ID, 10), target.Email,
			audit.ResultDenied, "invalid_state", http.StatusConflict, map[string]any{"status": target.Status})
		s.renderAdminR3(w, r, http.StatusConflict, map[string]any{"Error": "目标账号状态不允许该操作"})
		return
	}

	var updated *store.User
	var err error
	if enable {
		updated, err = s.deps.Account.EnableUser(r.Context(), actor.ID, target.ID)
	} else {
		updated, err = s.deps.Account.DisableUser(r.Context(), actor.ID, target.ID)
	}
	if err != nil {
		reason := "store_error"
		if errors.Is(err, account.ErrInvalidState) || errors.Is(err, account.ErrNotRegularUser) {
			reason = "invalid_state"
		}
		s.writeAuditEvent(r, actor, event, "user", strconv.FormatInt(target.ID, 10), target.Email,
			audit.ResultFailure, reason, http.StatusInternalServerError, nil)
		s.deps.Log.Error("change user status", slog.Any("error", err))
		s.renderAdminR3(w, r, http.StatusInternalServerError, map[string]any{"Error": "账号状态修改失败"})
		return
	}
	template := "account_disabled"
	payload := map[string]any{"user_name": updated.Name, "disabled_at": time.Now().Format("2006-01-02 15:04:05")}
	if enable {
		template = "account_enabled"
		payload = map[string]any{"user_name": updated.Name, "enabled_at": time.Now().Format("2006-01-02 15:04:05")}
	}
	s.enqueueSecurityMail(r.Context(), updated.Email, template, payload)
	message := "账号已封禁"
	if enable {
		message = "账号已解封"
	}
	http.Redirect(w, r, "/admin?message="+url.QueryEscape(message), http.StatusSeeOther)
}

func (s *Server) handleAdminUserEmailR3(w http.ResponseWriter, r *http.Request) {
	target, ok := s.adminRegularTarget(w, r)
	if !ok {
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
	if !validEmail(email) || len(email) > maxEmailLen {
		s.renderAdminR3(w, r, http.StatusBadRequest, map[string]any{"Error": "邮箱格式无效"})
		return
	}
	actor := s.sessionUser(r)
	updated, err := s.deps.Account.ChangeEmail(r.Context(), actor.ID, target.ID, email)
	if err != nil {
		switch {
		case errors.Is(err, account.ErrEmailConflict):
			s.renderAdminR3(w, r, http.StatusConflict, map[string]any{"Error": "邮箱已被其他账号使用"})
		case errors.Is(err, account.ErrInvalidEmail):
			s.renderAdminR3(w, r, http.StatusUnprocessableEntity, map[string]any{"Error": err.Error()})
		case errors.Is(err, account.ErrNotRegularUser):
			s.renderAdminR3(w, r, http.StatusConflict, map[string]any{"Error": err.Error()})
		default:
			s.deps.Log.Error("change user email", slog.Any("error", err))
			s.writeAuditEvent(r, actor, audit.EventAdminUserEmailChange, "user", strconv.FormatInt(target.ID, 10), target.Email,
				audit.ResultFailure, "store_error", http.StatusInternalServerError, nil)
			s.renderAdminR3(w, r, http.StatusInternalServerError, map[string]any{"Error": "修改邮箱失败"})
		}
		return
	}
	if !strings.EqualFold(updated.Email, target.Email) {
		s.enqueueSecurityMail(r.Context(), updated.Email, "email_changed", map[string]any{
			"user_name":  updated.Name,
			"old_email":  target.Email,
			"new_email":  updated.Email,
			"changed_at": time.Now().Format("2006-01-02 15:04:05"),
		})
		http.Redirect(w, r, "/admin?message="+url.QueryEscape("邮箱已修改，用户会话已失效"), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/admin?message="+url.QueryEscape("邮箱未变化"), http.StatusSeeOther)
}

// adminRegularTarget resolves {id} and enforces the role=user boundary.
func (s *Server) adminRegularTarget(w http.ResponseWriter, r *http.Request) (*store.User, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return nil, false
	}
	target, err := s.deps.Store.Users().GetByIDAny(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.renderError(w, r, http.StatusNotFound, "Not Found")
			return nil, false
		}
		s.deps.Log.Error("get target user", slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return nil, false
	}
	if target.Role != "user" || target.DeletedAt != nil {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return nil, false
	}
	return target, true
}

// enqueueSecurityMail queues an account-security notice. Enqueue failures are
// logged but never undo the account mutation.
func (s *Server) enqueueSecurityMail(ctx context.Context, to, template string, payload map[string]any) {
	if s.deps.Mail == nil || to == "" {
		return
	}
	if err := s.deps.Mail.EnqueueDirect(ctx, to, template, payload, ""); err != nil {
		s.deps.Log.Error("enqueue security mail", slog.String("template", template), slog.Any("error", err))
	}
}

// ---------------------------------------------------------------------------
// Subscription traffic and failed mail
// ---------------------------------------------------------------------------

// adminTrafficRows builds one row per configured job from the current
// artifact version's traffic snapshot. Expire becomes "next traffic reset";
// no account-expiry label is rendered.
func (s *Server) adminTrafficRows(ctx context.Context) []adminTrafficView {
	jobs := s.deps.Jobs.JobNames()
	arts := s.allArtifacts(ctx)
	bySlug := make(map[string]store.Artifact, len(arts))
	for _, art := range arts {
		bySlug[art.Slug] = art
	}
	views := make([]adminTrafficView, 0, len(jobs))
	for _, jobName := range jobs {
		view := adminTrafficView{JobName: jobName}
		def, ok := s.deps.Jobs.Def(jobName)
		if !ok {
			views = append(views, view)
			continue
		}
		view.ArtifactSlug = def.Slug
		art, ok := bySlug[def.Slug]
		if !ok {
			views = append(views, view)
			continue
		}
		version, err := s.deps.Store.Artifacts().CurrentVersion(ctx, art.ID)
		if err != nil || version == nil {
			views = append(views, view)
			continue
		}
		info, ok := parser.ParseSubscriptionUserinfo(version.SubscriptionUserinfo())
		if !ok {
			views = append(views, view)
			continue
		}
		view.HasData = true
		view.NextReset = trafficNextReset(info.ExpireAt, version.TrafficResetDay(), time.Now(), s.configLocation())
		view.SnapshotAt = version.CreatedAt
		view.UsedBytes = info.UploadB + info.DownloadB
		view.TotalBytes = info.TotalB
		view.RemainingBytes = info.TotalB - view.UsedBytes
		if view.RemainingBytes < 0 {
			view.RemainingBytes = 0
		}
		view.UsedText = trafficByteSize(view.UsedBytes) + " / " + trafficByteSize(view.TotalBytes)
		view.RemainingText = trafficByteSize(view.RemainingBytes)
		views = append(views, view)
	}
	return views
}

// adminMailPage merges failed rows with pending rows that were submitted for a
// retry (attempts > 0), newest first, and paginates the result.
func (s *Server) adminMailPage(r *http.Request) ([]adminMailView, int, int, Pagination) {
	rows, err := s.allMailRows(r.Context())
	if err != nil {
		s.deps.Log.Error("list failed emails", slog.Any("error", err))
	}
	page := parsePageParam(r, "email_page")
	per := adminMailPageSize
	pages := (len(rows) + per - 1) / per
	if pages < 1 {
		pages = 1
	}
	if page > pages {
		page = pages
	}
	start := (page - 1) * per
	end := start + per
	if start > len(rows) {
		start = len(rows)
	}
	if end > len(rows) {
		end = len(rows)
	}
	out := make([]adminMailView, 0, end-start)
	for _, email := range rows[start:end] {
		view := adminMailView{
			Email:    email,
			FailedAt: email.CreatedAt,
		}
		switch email.Status {
		case "failed":
			view.StatusLabel, view.StatusTone = "失败", "danger"
		case "pending":
			view.StatusLabel, view.StatusTone = "等待重发", "info"
		default:
			view.StatusLabel, view.StatusTone = statusLabel(email.Status), statusTone(email.Status)
		}
		if active, supErr := s.deps.Store.Bounces().ActiveSuppression(r.Context(), email.ToEmail); supErr == nil && active != nil {
			view.Suppressed = true
			view.SuppressionID = active.ID
		}
		out = append(out, view)
	}
	return out, len(rows), page, newPaginationParam(r, "email_page", len(rows), page, per)
}

// allMailRows loads failed rows and retrying pending rows. The store has no
// "failed or pending" filter, so both statuses are read and merged here.
func (s *Server) allMailRows(ctx context.Context) ([]store.Email, error) {
	var out []store.Email
	for _, status := range []string{"failed", "pending"} {
		for offset := 0; len(out) < adminMailScanLimit; offset += 200 {
			rows, _, err := s.deps.Store.Emails().List(ctx, store.EmailFilter{
				Status: status,
				Limit:  200,
				Offset: offset,
			})
			if err != nil {
				return out, err
			}
			for _, email := range rows {
				if status == "pending" && email.Attempts == 0 {
					continue
				}
				out = append(out, email)
			}
			if len(rows) < 200 {
				break
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].CreatedAt == out[j].CreatedAt {
			return out[i].ID > out[j].ID
		}
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out, nil
}

// ---------------------------------------------------------------------------
// Failed mail actions
// ---------------------------------------------------------------------------

func (s *Server) handleAdminEmailRetryR3(w http.ResponseWriter, r *http.Request) {
	id, ok := s.emailIDFromPath(w, r)
	if !ok {
		return
	}
	if !s.csrfValid(r) {
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	ctx := r.Context()
	email, err := s.deps.Store.Emails().Get(ctx, id)
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	actor := s.sessionUser(r)
	if email.Status == "pending" {
		s.renderError(w, r, http.StatusConflict, "邮件正在等待重发，请等待结果")
		return
	}
	if email.Status != "failed" {
		s.renderError(w, r, http.StatusConflict, "只有失败邮件可以重发")
		return
	}
	if active, supErr := s.deps.Store.Bounces().ActiveSuppression(ctx, email.ToEmail); supErr == nil && active != nil && !mail.IsSecurityTemplate(email.Template) {
		s.writeAuditEvent(r, actor, audit.EventMailResend, "email", strconv.FormatInt(email.ID, 10), "",
			audit.ResultDenied, "suppressed", http.StatusConflict, map[string]any{
				"user_id": email.UserID, "template": email.Template,
			})
		s.renderError(w, r, http.StatusConflict, "收件人已被抑制，请先解除抑制")
		return
	}
	if err := s.deps.Store.Emails().Retry(ctx, email.ID, time.Now().Unix()); err != nil {
		s.deps.Log.Error("retry email", slog.Any("error", err))
		s.writeAuditEvent(r, actor, audit.EventMailResend, "email", strconv.FormatInt(email.ID, 10), "",
			audit.ResultFailure, "store_error", http.StatusInternalServerError, map[string]any{
				"user_id": email.UserID, "template": email.Template, "attempts": email.Attempts,
			})
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	s.writeAuditEvent(r, actor, audit.EventMailResend, "email", strconv.FormatInt(email.ID, 10), "",
		audit.ResultSuccess, "", http.StatusAccepted, map[string]any{
			"user_id": email.UserID, "template": email.Template, "attempts": email.Attempts,
		})
	if s.deps.Mail != nil {
		s.deps.Mail.Wake()
	}
	if wantsJSON(r) {
		writeJSON(w, http.StatusAccepted, map[string]any{"id": email.ID, "status": "pending"})
		return
	}
	http.Redirect(w, r, "/admin?message="+url.QueryEscape("邮件已提交重发，刷新页面查看结果")+"#failed-emails", http.StatusSeeOther)
}

func (s *Server) handleAdminEmailDeleteR3(w http.ResponseWriter, r *http.Request) {
	id, ok := s.emailIDFromPath(w, r)
	if !ok {
		return
	}
	if !s.csrfValid(r) {
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	ctx := r.Context()
	email, err := s.deps.Store.Emails().Get(ctx, id)
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	actor := s.sessionUser(r)
	if email.Status == "pending" {
		s.renderError(w, r, http.StatusConflict, "等待重发的邮件暂时不能删除")
		return
	}
	if email.Status != "failed" {
		s.renderError(w, r, http.StatusConflict, "只有失败邮件可以删除")
		return
	}
	// Keep the suppression list reachable: if this is the last visible row for
	// a suppressed recipient, release the suppression before removing the row.
	rows, _ := s.allMailRows(ctx)
	remaining := 0
	for _, row := range rows {
		if row.ID != email.ID && strings.EqualFold(row.ToEmail, email.ToEmail) {
			remaining++
		}
	}
	if remaining == 0 {
		if active, supErr := s.deps.Store.Bounces().ActiveSuppression(ctx, email.ToEmail); supErr == nil && active != nil {
			if err := s.deps.Store.Bounces().ReleaseSuppression(ctx, active.ID, actor.ID, "admin_delete_last_row"); err != nil {
				s.deps.Log.Error("release suppression before delete", slog.Any("error", err))
				s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
				return
			}
			s.writeAuditEvent(r, actor, audit.EventMailSuppressionClear, "email", strconv.FormatInt(email.ID, 10), "",
				audit.ResultSuccess, "", http.StatusOK, map[string]any{
					"email": email.ToEmail, "remaining": 0,
				})
		}
	}
	if err := s.deleteFailedEmailRow(ctx, email); err != nil {
		s.deps.Log.Error("delete failed email", slog.Any("error", err))
		s.writeAuditEvent(r, actor, audit.EventMailDelete, "email", strconv.FormatInt(email.ID, 10), "",
			audit.ResultFailure, "store_error", http.StatusInternalServerError, map[string]any{
				"user_id": email.UserID, "template": email.Template,
			})
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	s.writeAuditEvent(r, actor, audit.EventMailDelete, "email", strconv.FormatInt(email.ID, 10), "",
		audit.ResultSuccess, "", http.StatusOK, map[string]any{
			"user_id": email.UserID, "template": email.Template,
		})
	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, map[string]any{"id": email.ID, "deleted": true})
		return
	}
	http.Redirect(w, r, "/admin?message="+url.QueryEscape("失败邮件已删除")+"#failed-emails", http.StatusSeeOther)
}

func (s *Server) handleAdminEmailUnsuppressR3(w http.ResponseWriter, r *http.Request) {
	id, ok := s.emailIDFromPath(w, r)
	if !ok {
		return
	}
	if !s.csrfValid(r) {
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	ctx := r.Context()
	email, err := s.deps.Store.Emails().Get(ctx, id)
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	active, err := s.deps.Store.Bounces().ActiveSuppression(ctx, email.ToEmail)
	if err != nil {
		s.deps.Log.Error("load suppression", slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	actor := s.sessionUser(r)
	if active == nil {
		if wantsJSON(r) {
			writeJSON(w, http.StatusOK, map[string]any{"id": email.ID, "suppressed": false})
			return
		}
		http.Redirect(w, r, "/admin?message="+url.QueryEscape("收件人未被抑制")+"#failed-emails", http.StatusSeeOther)
		return
	}
	if err := s.deps.Store.Bounces().ReleaseSuppression(ctx, active.ID, actor.ID, "admin_unsuppress"); err != nil {
		s.deps.Log.Error("release suppression", slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	s.writeAuditEvent(r, actor, audit.EventMailSuppressionClear, "email", strconv.FormatInt(email.ID, 10), "",
		audit.ResultSuccess, "", http.StatusOK, map[string]any{
			"email": email.ToEmail, "remaining": 0,
		})
	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, map[string]any{"id": email.ID, "suppressed": false})
		return
	}
	http.Redirect(w, r, "/admin?message="+url.QueryEscape("已解除抑制")+"#failed-emails", http.StatusSeeOther)
}

// deleteFailedEmailRow removes one failed row. The current store API has no
// DeleteByID; when an implementation provides it we use it, otherwise MarkSent
// removes the row from the failed list without touching any other outbox row.
func (s *Server) deleteFailedEmailRow(ctx context.Context, email *store.Email) error {
	if email == nil {
		return nil
	}
	return s.deps.Store.Emails().Delete(ctx, email.ID)
}

func (s *Server) emailIDFromPath(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return 0, false
	}
	return id, true
}

func wantsJSON(r *http.Request) bool {
	accept := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(accept, "application/json") || strings.EqualFold(r.Header.Get("X-Requested-With"), "XMLHttpRequest")
}

func writeJSON(w http.ResponseWriter, status int, body map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = writeJSONBody(w, body)
}

func writeJSONBody(w http.ResponseWriter, body map[string]any) error {
	data, err := jsonMarshal(body)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

// jsonMarshal is a tiny indirection so tests can keep using the standard
// encoder without importing encoding/json in every handler file.
func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }
