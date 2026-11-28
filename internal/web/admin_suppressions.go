package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"jms2c/internal/audit"
	"jms2c/internal/store"
)

// adminEmailBounceView is the read-only configuration plus the two ledger
// tables of the email suppression block on /admin/settings#suppressions.
type adminEmailBounceView struct {
	BounceEnabled bool
	DSNEnabled    bool
	DSNDir        string

	ActiveCount int

	Suppressions          []adminSuppressionView
	SuppressionPagination Pagination
	SuppressionQuery      string
	SuppressionStatus     string

	Bounces          []adminBounceView
	BouncePagination Pagination
}

type adminSuppressionView struct {
	ID              int64
	Email           string
	UserLabel       string
	Reason          string
	ReasonLabel     string
	CreatedAt       int64
	CreatedByLabel  string
	ReleasedAt      *int64
	ReleasedByLabel string
	Active          bool
}

type adminBounceView struct {
	ID             int64
	Email          string
	Kind           string
	KindLabel      string
	Source         string
	SourceLabel    string
	Template       string
	SMTPCode       int
	EnhancedStatus string
	CreatedAt      int64
}

// adminFailedEmailView adds suppression state to one failed outbox row so the
// settings page can replace the normal retry button.
type adminFailedEmailView struct {
	ID            int64
	ToEmail       string
	Template      string
	Attempts      int
	NextAttemptAt int64
	LastError     string
	Suppressed    bool
	SuppressionID int64
}

const adminSuppressionPageSize = 20

// adminEmailReturnTo accepts only the two admin pages that render the shared
// failed-email partial. Any other value falls back to the settings page.
func adminEmailReturnTo(raw string) string {
	if strings.TrimSpace(raw) == "/admin" {
		return "/admin"
	}
	return "/admin/settings"
}

func adminEmailRedirectURL(path, message, fragment string) string {
	if path == "/admin" {
		fragment = "failed-emails"
	} else {
		path = "/admin/settings"
	}
	target := path + "?message=" + url.QueryEscape(message)
	if fragment != "" {
		target += "#" + fragment
	}
	return target
}

// adminEmailBounceViewData loads the suppression and bounce tables. The query
// carries sq, sstatus, spage and bpage; the bounces table only paginates.
func (s *Server) adminEmailBounceViewData(ctx context.Context, q url.Values) adminEmailBounceView {
	cfg := s.deps.Config.Mail.Bounce
	view := adminEmailBounceView{
		BounceEnabled:     cfg.Enabled,
		DSNEnabled:        cfg.DSNEnabled,
		DSNDir:            cfg.DSNDir,
		SuppressionQuery:  strings.TrimSpace(q.Get("sq")),
		SuppressionStatus: normalizeSuppressionStatus(q.Get("sstatus")),
	}
	if view.DSNDir == "" {
		view.DSNDir = "bounce"
	}

	spage := parsePageValue(q, "spage")
	suppressions, total, err := s.deps.Store.Bounces().ListSuppressions(ctx, store.SuppressionFilter{
		Email:  view.SuppressionQuery,
		Status: view.SuppressionStatus,
		Limit:  adminSuppressionPageSize,
		Offset: (spage - 1) * adminSuppressionPageSize,
	})
	if err != nil {
		s.deps.Log.Error("list email suppressions", slog.Any("error", err))
	}
	if total > 0 && spage > (total+adminSuppressionPageSize-1)/adminSuppressionPageSize {
		spage = (total + adminSuppressionPageSize - 1) / adminSuppressionPageSize
	}
	view.SuppressionPagination = settingsPagination(q, "spage", total, spage, adminSuppressionPageSize)

	labels := make(map[int64]string)
	for _, sup := range suppressions {
		view.Suppressions = append(view.Suppressions, adminSuppressionView{
			ID:              sup.ID,
			Email:           sup.Email,
			UserLabel:       s.adminUserLabel(ctx, sup.UserID, labels),
			Reason:          sup.Reason,
			ReasonLabel:     suppressionReasonLabel(sup.Reason),
			CreatedAt:       sup.CreatedAt,
			CreatedByLabel:  s.adminUserLabel(ctx, sup.CreatedBy, labels),
			ReleasedAt:      sup.ReleasedAt,
			ReleasedByLabel: s.adminUserLabel(ctx, sup.ReleasedBy, labels),
			Active:          sup.Active(),
		})
	}

	bpage := parsePageValue(q, "bpage")
	bounces, bounceTotal, err := s.deps.Store.Bounces().ListBounces(ctx, store.BounceFilter{
		Limit:  adminSuppressionPageSize,
		Offset: (bpage - 1) * adminSuppressionPageSize,
	})
	if err != nil {
		s.deps.Log.Error("list email bounces", slog.Any("error", err))
	}
	if bounceTotal > 0 && bpage > (bounceTotal+adminSuppressionPageSize-1)/adminSuppressionPageSize {
		bpage = (bounceTotal + adminSuppressionPageSize - 1) / adminSuppressionPageSize
	}
	view.BouncePagination = settingsPagination(q, "bpage", bounceTotal, bpage, adminSuppressionPageSize)
	for _, bounce := range bounces {
		view.Bounces = append(view.Bounces, adminBounceView{
			ID:             bounce.ID,
			Email:          bounce.Email,
			Kind:           bounce.Kind,
			KindLabel:      bounceKindLabel(bounce.Kind),
			Source:         bounce.Source,
			SourceLabel:    bounceSourceLabel(bounce.Source),
			Template:       bounce.Template,
			SMTPCode:       bounce.SMTPCode,
			EnhancedStatus: bounce.EnhancedStatus,
			CreatedAt:      bounce.CreatedAt,
		})
	}

	if count, err := s.deps.Store.Bounces().CountActiveSuppressions(ctx); err != nil {
		s.deps.Log.Error("count active suppressions", slog.Any("error", err))
	} else {
		view.ActiveCount = count
	}
	return view
}

// adminFailedEmailViewData returns up to 20 failed outbox rows with their
// current suppression state. The suppression lookup is one query per row; the
// failed list is short and already paginated.
func (s *Server) adminFailedEmailViewData(ctx context.Context) ([]adminFailedEmailView, int64) {
	list, total, err := s.deps.Store.Emails().List(ctx, store.EmailFilter{
		Status: "failed",
		Limit:  20,
	})
	if err != nil {
		s.deps.Log.Error("list failed emails", slog.Any("error", err))
		return nil, 0
	}
	views := make([]adminFailedEmailView, 0, len(list))
	for _, email := range list {
		view := adminFailedEmailView{
			ID:            email.ID,
			ToEmail:       email.ToEmail,
			Template:      email.Template,
			Attempts:      email.Attempts,
			NextAttemptAt: email.NextAttemptAt,
			LastError:     email.LastError,
			// If the lookup fails, fall back to the recorded error so the
			// page never offers a retry that the worker would block.
			Suppressed: isSuppressedLastError(email.LastError),
		}
		active, err := s.deps.Store.Bounces().ActiveSuppression(ctx, email.ToEmail)
		if err != nil {
			s.deps.Log.Error("check active suppression",
				slog.Int64("outbox_id", email.ID),
				slog.String("email_hash", emailLogRef(email.ToEmail)),
				slog.Any("error", err))
		} else {
			view.Suppressed = active != nil
			if active != nil {
				view.SuppressionID = active.ID
			}
		}
		views = append(views, view)
	}
	return views, int64(total)
}

// handleAdminEmailSuppressions creates one manual suppression. The submitted
// reason text is audit data only; the row stores the constrained "manual"
// reason required by the schema.
func (s *Server) handleAdminEmailSuppressions(w http.ResponseWriter, r *http.Request) {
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
	actor := s.sessionUser(r)
	email := strings.ToLower(strings.TrimSpace(r.PostFormValue("email")))
	if !validEmail(email) {
		s.renderError(w, r, http.StatusBadRequest, "邮箱格式无效")
		return
	}
	reason := strings.TrimSpace(r.PostFormValue("reason"))
	if reason == "" {
		s.renderError(w, r, http.StatusBadRequest, "请填写抑制原因")
		return
	}
	if utf8.RuneCountInString(reason) > 200 {
		s.renderError(w, r, http.StatusBadRequest, "抑制原因最多 200 个字符")
		return
	}

	sup, created, err := s.deps.Store.Bounces().Suppress(r.Context(), email, store.SuppressionReasonManual, nil, &actor.ID)
	if err != nil {
		s.deps.Log.Error("create manual suppression",
			slog.String("email_hash", emailLogRef(email)),
			slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "保存抑制失败")
		return
	}

	result := audit.ResultOK
	message := "已抑制该邮箱"
	if !created {
		result = audit.ResultSkipped
		message = "该邮箱已在抑制列表中"
	} else if s.deps.Metrics != nil {
		s.deps.Metrics.ObserveEmailSuppressed("blocked")
	}
	s.auditAdminEmailAction(r, actor, "admin.email.suppress", email, result, map[string]any{
		"suppression_id": sup.ID,
		"reason":         store.SuppressionReasonManual,
		"note":           reason,
		"created":        created,
	})
	s.redirect(w, r, "/admin/settings?message="+url.QueryEscape(message)+"#suppressions")
}

// handleAdminEmailSuppressionRelease releases one suppression and optionally
// resets the outbox rows that failed because the address was suppressed.
func (s *Server) handleAdminEmailSuppressionRelease(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.csrfValid(r) {
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	id, action, ok := parseIDAction(r.URL.Path, "/admin/email/suppressions/")
	if !ok || action != "release" || id <= 0 {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid form")
		return
	}
	returnTo := adminEmailReturnTo(r.PostFormValue("return_to"))
	ctx := r.Context()
	actor := s.sessionUser(r)
	sup, err := s.suppressionByID(ctx, id)
	if err != nil {
		s.deps.Log.Error("find suppression", slog.Int64("suppression_id", id), slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	if sup == nil {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	if !sup.Active() {
		s.auditAdminEmailAction(r, actor, "admin.email.release", sup.Email, audit.ResultSkipped, map[string]any{
			"suppression_id": sup.ID,
			"already":        true,
		})
		s.redirect(w, r, adminEmailRedirectURL(returnTo, "该抑制记录已解除", "suppressions"))
		return
	}

	releaseReason := strings.TrimSpace(r.PostFormValue("reason"))
	if utf8.RuneCountInString(releaseReason) > 200 {
		s.renderError(w, r, http.StatusBadRequest, "解除原因最多 200 个字符")
		return
	}
	if err := s.deps.Store.Bounces().ReleaseSuppression(ctx, sup.ID, actor.ID, releaseReason); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.redirect(w, r, adminEmailRedirectURL(returnTo, "该抑制记录已解除", "suppressions"))
			return
		}
		s.deps.Log.Error("release suppression", slog.Int64("suppression_id", sup.ID), slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "解除抑制失败")
		return
	}
	if s.deps.Metrics != nil {
		s.deps.Metrics.ObserveEmailSuppressed("released")
	}

	retryFailed := r.PostFormValue("retry_failed") == "1" || r.PostFormValue("retry_failed") == "on"
	var reset int64
	if retryFailed {
		reset = s.retrySuppressedOutbox(ctx, sup.Email)
		if reset > 0 && s.deps.Mail != nil {
			s.deps.Mail.Wake()
		}
	}
	s.auditAdminEmailAction(r, actor, "admin.email.release", sup.Email, audit.ResultOK, map[string]any{
		"suppression_id": sup.ID,
		"retry_failed":   retryFailed,
		"reset_emails":   reset,
		"reason":         releaseReason,
	})
	message := "已解除抑制"
	if retryFailed {
		message = "已解除抑制并重置 " + strconv.FormatInt(reset, 10) + " 封失败邮件"
	}
	s.redirect(w, r, adminEmailRedirectURL(returnTo, message, "suppressions"))
}

// suppressionByID scans the suppression table. The repository filters by email
// and status only; retention keeps the table small and this path is rare.
func (s *Server) suppressionByID(ctx context.Context, id int64) (*store.EmailSuppression, error) {
	list, _, err := s.deps.Store.Bounces().ListSuppressions(ctx, store.SuppressionFilter{Status: "all"})
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].ID == id {
			return &list[i], nil
		}
	}
	return nil, nil
}

// retrySuppressedOutbox moves failed rows for email whose last error marks a
// suppression back to pending. Other failures are left untouched.
func (s *Server) retrySuppressedOutbox(ctx context.Context, email string) int64 {
	list, _, err := s.deps.Store.Emails().List(ctx, store.EmailFilter{Status: "failed"})
	if err != nil {
		s.deps.Log.Error("list failed emails for release", slog.Any("error", err))
		return 0
	}
	now := time.Now().Unix()
	var reset int64
	for _, row := range list {
		if !strings.EqualFold(row.ToEmail, email) || !isSuppressedLastError(row.LastError) {
			continue
		}
		if err := s.deps.Store.Emails().Retry(ctx, row.ID, now); err != nil {
			s.deps.Log.Error("reset suppressed email", slog.Int64("outbox_id", row.ID), slog.Any("error", err))
			continue
		}
		reset++
	}
	return reset
}

// auditAdminEmailAction fills the request's unified audit row for manual
// suppression changes. Email is the target label; no token or diagnostic text
// is recorded.
func (s *Server) auditAdminEmailAction(r *http.Request, actor *store.User, auditType, email, result string, detail map[string]any) {
	entry := audit.EntryFromContext(r.Context())
	if entry == nil {
		return
	}
	setAuditActor(entry, actor)
	entry.SetType(auditType).
		SetTarget("email", email, email).
		SetResult(result)
	for key, value := range detail {
		entry.SetBusiness(key, value)
	}
}

// auditSuppressedRetryDenied records a 409 refusal without changing the row.
func (s *Server) auditSuppressedRetryDenied(r *http.Request, actor *store.User, email *store.Email) {
	entry := audit.EntryFromContext(r.Context())
	if entry == nil || email == nil {
		return
	}
	setAuditActor(entry, actor)
	entry.SetType("system.email.retry").
		SetTarget("email_outbox", strconv.FormatInt(email.ID, 10), email.ToEmail).
		SetResult(audit.ResultDenied).
		SetReason("recipient_suppressed").
		SetBusiness("template", email.Template).
		SetBusiness("previous_status", email.Status).
		SetBusiness("attempts", email.Attempts)
}

func isSuppressedLastError(lastError string) bool {
	return strings.HasPrefix(strings.TrimSpace(lastError), "recipient_suppressed")
}

func normalizeSuppressionStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "released":
		return "released"
	case "all":
		return "all"
	default:
		return "active"
	}
}

func suppressionReasonLabel(reason string) string {
	switch reason {
	case store.SuppressionReasonHardBounce:
		return "硬退信"
	case store.SuppressionReasonManual:
		return "手工抑制"
	default:
		return reason
	}
}

func bounceKindLabel(kind string) string {
	switch kind {
	case store.BounceKindHard:
		return "硬退信"
	case store.BounceKindSoft:
		return "软退信"
	case store.BounceKindMessage:
		return "消息拒收"
	case store.BounceKindDSN:
		return "DSN"
	default:
		return kind
	}
}

func bounceSourceLabel(source string) string {
	switch source {
	case store.BounceSourceSMTP:
		return "SMTP"
	case store.BounceSourceDSN:
		return "DSN"
	case store.BounceSourceManual:
		return "手工"
	default:
		return source
	}
}

// adminUserLabel resolves a user ID to a display label. A nil ID means the
// action came from the system; lookups are cached per page render.
func (s *Server) adminUserLabel(ctx context.Context, id *int64, cache map[int64]string) string {
	if id == nil || *id == 0 {
		return "系统"
	}
	if label, ok := cache[*id]; ok {
		return label
	}
	user, err := s.deps.Store.Users().GetByIDAny(ctx, *id)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.deps.Log.Error("load user label", slog.Int64("user_id", *id), slog.Any("error", err))
		}
		cache[*id] = "#" + strconv.FormatInt(*id, 10)
		return cache[*id]
	}
	label := strings.TrimSpace(user.Name)
	if label == "" {
		label = user.Email
	}
	if label != "" && user.Email != "" && user.Name != "" {
		label += " · " + user.Email
	}
	cache[*id] = label
	return label
}

// emailLogRef returns a stable, non-reversible reference for an address in
// logs. The full address stays in the database and audit target, never in an
// application log line.
func emailLogRef(email string) string {
	normalized := strings.ToLower(strings.TrimSpace(email))
	if normalized == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(normalized))
	return "sha256:" + hex.EncodeToString(sum[:6])
}

func parsePageValue(q url.Values, key string) int {
	page, _ := strconv.Atoi(q.Get(key))
	if page < 1 {
		page = 1
	}
	if page > maxPage {
		page = maxPage
	}
	return page
}

// settingsPagination builds the shared pagination widget without a request.
func settingsPagination(q url.Values, param string, total, page, limit int) Pagination {
	r := &http.Request{URL: &url.URL{Path: "/admin/settings", RawQuery: q.Encode()}}
	return newPaginationParam(r, param, total, page, limit)
}
