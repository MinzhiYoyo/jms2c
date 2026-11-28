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
	"jms2c/internal/auth"
	"jms2c/internal/link"
	"jms2c/internal/parser"
	"jms2c/internal/store"
)

// accountLinkView is one artifact entry used only by the shared node
// inventory helper. The download URL is built separately in
// accountDownloadURLs so the node component never needs a token.
type accountLinkView struct {
	Artifact store.Artifact
	URL      string
}

// accountDownloadURL is one artifact row on /account. Every row shares the
// account token; only the slug changes.
type accountDownloadURL struct {
	Slug     string
	Filename string
	URL      string
}

// accountTrafficRow mirrors the shared jms_admin_traffic row contract.
type accountTrafficRow struct {
	JobName       string
	ArtifactSlug  string
	HasData       bool
	NextReset     int64
	UsedText      string
	RemainingText string
	SnapshotAt    int64
}

func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	// Administrators have no account overview content; send them to /admin
	// instead of an empty /account page. Impersonation replaces the effective
	// user with a regular user, so this branch does not trigger there.
	user := s.sessionUser(r)
	if user != nil && user.IsAdmin() {
		http.Redirect(w, r, "/admin", http.StatusSeeOther)
		return
	}
	s.renderAccount(w, r, user, "")
}

// renderAccount renders the user overview: one token, one URL per artifact,
// subscription status and the read-only node inventory.
func (s *Server) renderAccount(w http.ResponseWriter, r *http.Request, user *store.User, errorMsg string) {
	s.renderAccountStatus(w, r, user, http.StatusOK, errorMsg)
}

func (s *Server) renderAccountStatus(w http.ResponseWriter, r *http.Request, user *store.User,
	status int, errorMsg string) {
	data := map[string]any{
		"Title":   "概览",
		"Now":     time.Now().Unix(),
		"Message": r.URL.Query().Get("message"),
		"Error":   errorMsg,
	}
	if user != nil && !user.IsAdmin() {
		ctx := r.Context()
		arts, err := s.deps.Store.Artifacts().List(ctx)
		if err != nil {
			s.deps.Log.Error("list account artifacts", slog.Any("error", err))
		}
		data["DownloadLinks"] = s.accountDownloadURLs(user, arts)
		data["Traffic"] = s.accountTraffic(ctx)
		data["Nodes"] = accountInventoryForUser(s.accountNodeInventory(ctx, s.legacyAccountLinks(r, user, arts)))
		data["CanReset"] = s.impersonationFrom(r) == nil
	} else {
		data["DownloadLinks"] = []accountDownloadURL{}
		data["Traffic"] = []accountTrafficRow{}
		data["Nodes"] = accountInventoryForUser(nodeInventoryView{})
		data["CanReset"] = false
	}
	s.renderStatus(w, r, "jms_account.html", status, data)
}

// accountInventoryForUser hides the job column and the resolved IP second
func accountInventoryForUser(view nodeInventoryView) nodeInventoryView {
	view.ShowJob = false
	for i := range view.Rows {
		view.Rows[i].ResolvedIP = ""
	}
	return view
}

// legacyAccountLinks adapts the artifact list to the node inventory view. The
// URL is intentionally empty: node rows only use the artifact slug.
func (s *Server) legacyAccountLinks(_ *http.Request, _ *store.User, arts []store.Artifact) []accountLinkView {
	links := make([]accountLinkView, 0, len(arts))
	for _, art := range arts {
		links = append(links, accountLinkView{Artifact: art})
	}
	return links
}

// accountDownloadURLs builds one URL per artifact from the account token.
func (s *Server) accountDownloadURLs(user *store.User, arts []store.Artifact) []accountDownloadURL {
	token := s.singleLinks().TokenForUser(user)
	if token == "" {
		return []accountDownloadURL{}
	}
	baseURL := s.deps.Config.PublicURL("/d")
	out := make([]accountDownloadURL, 0, len(arts))
	seen := make(map[string]struct{}, len(arts))
	for _, art := range arts {
		// Startup upserts one artifact row per configured job before the first
		// successful run. Without a current version the URL would be a dead
		// link, so only published artifacts appear on the overview.
		if art.CurrentVersionID == nil {
			continue
		}
		slug := strings.TrimSpace(art.Slug)
		if slug == "" {
			continue
		}
		if _, ok := seen[slug]; ok {
			continue
		}
		seen[slug] = struct{}{}
		out = append(out, accountDownloadURL{
			Slug:     slug,
			Filename: art.Filename,
			URL:      baseURL + "/" + token + "/" + slug,
		})
	}
	return out
}

// accountTraffic reads the traffic snapshot embedded in each job's current
// artifact version. It never calls the upstream while rendering.
func (s *Server) accountTraffic(ctx context.Context) []accountTrafficRow {
	if s.deps.Jobs == nil {
		return []accountTrafficRow{}
	}
	jobs := s.deps.Jobs.JobNames()
	if len(jobs) == 0 {
		return []accountTrafficRow{}
	}
	arts, err := s.deps.Store.Artifacts().List(ctx)
	if err != nil {
		s.deps.Log.Error("list artifacts for account traffic", slog.Any("error", err))
	}
	bySlug := make(map[string]store.Artifact, len(arts))
	for _, art := range arts {
		bySlug[art.Slug] = art
	}

	rows := make([]accountTrafficRow, 0, len(jobs))
	for _, jobName := range jobs {
		row := accountTrafficRow{JobName: jobName}
		def, ok := s.deps.Jobs.Def(jobName)
		if !ok {
			rows = append(rows, row)
			continue
		}
		row.ArtifactSlug = def.Slug
		art, ok := bySlug[def.Slug]
		if !ok {
			rows = append(rows, row)
			continue
		}
		version, err := s.deps.Store.Artifacts().CurrentVersion(ctx, art.ID)
		if err != nil || version == nil {
			rows = append(rows, row)
			continue
		}
		row.SnapshotAt = version.CreatedAt
		info, ok := parser.ParseSubscriptionUserinfo(version.SubscriptionUserinfo())
		if !ok {
			rows = append(rows, row)
			continue
		}
		used := info.UploadB + info.DownloadB
		remaining := info.TotalB - used
		if remaining < 0 {
			remaining = 0
		}
		row.HasData = true
		row.NextReset = trafficNextReset(info.ExpireAt, version.TrafficResetDay(), time.Now(), s.configLocation())
		// Share the admin overview formatter so both pages render the same
		// 1024-based units with one decimal (for example "100.0 GB").
		row.UsedText = trafficByteSize(used)
		if info.TotalB > 0 {
			row.UsedText += " / " + trafficByteSize(info.TotalB)
			row.RemainingText = trafficByteSize(remaining)
		} else {
			row.UsedText += " / 不限"
			row.RemainingText = "—"
		}
		rows = append(rows, row)
	}
	return rows
}

// singleLinks returns the R3 one-token service from the shared dependencies.
func (s *Server) singleLinks() *link.SingleService {
	if s.deps.SingleLinks != nil {
		return s.deps.SingleLinks
	}
	return link.NewSingleService(s.deps.Links, s.deps.Store, s.deps.Audit)
}

// renderAccountSettings renders the three-block settings page: password,
// update notification and theme.
func (s *Server) renderAccountSettings(w http.ResponseWriter, r *http.Request, errorMsg string) {
	s.renderAccountSettingsWith(w, r, http.StatusOK, errorMsg, nil)
}

func (s *Server) renderAccountSettingsWith(w http.ResponseWriter, r *http.Request, status int, errorMsg string, extra map[string]any) {
	data := map[string]any{
		"Title":   "设置",
		"Message": r.URL.Query().Get("message"),
		"Error":   errorMsg,
	}
	if user := s.sessionUser(r); user != nil {
		data["NotifyUpdates"] = user.NotifyUpdates
	}
	data["CanManage"] = s.impersonationFrom(r) == nil
	for key, value := range extra {
		data[key] = value
	}
	s.renderStatus(w, r, "jms_account_settings.html", status, data)
}

func (s *Server) handleAccountSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	s.renderAccountSettings(w, r, "")
}

// accountByteSize renders a byte count with a trimmed one-decimal unit.
func accountByteSize(n int64) string {
	if n < 1024 {
		return strconv.FormatInt(n, 10) + " B"
	}
	units := []string{"KB", "MB", "GB", "TB"}
	value := float64(n)
	for _, unit := range units {
		value /= 1024
		if value < 1024 || unit == units[len(units)-1] {
			text := strconv.FormatFloat(value, 'f', 1, 64)
			text = strings.TrimSuffix(text, ".0")
			return text + " " + unit
		}
	}
	return strconv.FormatInt(n, 10) + " B"
}

// handleAccountLink keeps the legacy /account/link path working by sending
// browsers to the overview page.
func (s *Server) handleAccountLink(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func (s *Server) handleAccountDownloads(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

// handleAccountSecurity keeps /account/security as a 303 redirect; password
// changes now live on /account/settings.
func (s *Server) handleAccountSecurity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	http.Redirect(w, r, "/account/settings", http.StatusSeeOther)
}

// linkRotateAllowed applies the per-user link reset limit. The default is
func (s *Server) linkRotateAllowed(userID int64) (bool, time.Duration) {
	limit := s.deps.Config.Security.RateLimit.LinkRotate.UserPerHour
	if limit <= 0 {
		limit = 5
	}
	if s.limiter == nil {
		return true, 0
	}
	return s.limiter.Allow("link:rotate:"+strconv.FormatInt(userID, 10), limit, time.Hour)
}

func (s *Server) handleAccountLinkRotate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	user := s.sessionUser(r)
	if user == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if !s.csrfValid(r) {
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	if allowed, retry := s.linkRotateAllowed(user.ID); !allowed {
		s.setRetryAfter(w, retry)
		s.renderAccountStatus(w, r, user, http.StatusTooManyRequests, "重置过于频繁，请稍后再试")
		return
	}

	ctx := r.Context()
	if err := s.singleLinks().Rotate(ctx, user.ID, user.ID); err != nil {
		s.deps.Log.Error("rotate account link", slog.Any("error", err))
		if errors.Is(err, link.ErrForbidden) || errors.Is(err, store.ErrNotFound) {
			s.renderError(w, r, http.StatusNotFound, "Not Found")
			return
		}
		s.renderAccountStatus(w, r, user, http.StatusInternalServerError, "链接重置失败，请稍后重试")
		return
	}
	if s.deps.Mail != nil {
		_ = s.deps.Mail.EnqueueDirect(ctx, user.Email, "link_rotated", map[string]any{
			"user_name":   user.Name,
			"rotated_at":  time.Now().Format("2006-01-02 15:04:05"),
			"account_url": s.deps.Config.PublicURL("/account"),
		}, "")
	}
	s.redirect(w, r, "/account?message=链接已重置")
}

func (s *Server) handleAccountPassword(w http.ResponseWriter, r *http.Request) {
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
	user := s.sessionUser(r)
	if user == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if allowed, retry := s.passwordChangeAllowed(r, user.ID); !allowed {
		s.setRetryAfter(w, retry)
		s.renderAccountSettingsWith(w, r, http.StatusTooManyRequests, "操作过于频繁，请稍后再试", nil)
		return
	}
	s.changePassword(w, r, user, func(message string) {
		s.renderAccountSettings(w, r, message)
	}, "/account/settings?message=密码已修改")
}

// passwordChangeAllowed applies the self-service password limits: per user and
func (s *Server) passwordChangeAllowed(r *http.Request, userID int64) (bool, time.Duration) {
	if s.limiter == nil {
		return true, 0
	}
	cfg := s.deps.Config.Security.RateLimit.PasswordChange
	userLimit := cfg.PerUserPerHour
	if userLimit <= 0 {
		userLimit = 5
	}
	if allowed, retry := s.limiter.Allow("pw:user:"+strconv.FormatInt(userID, 10), userLimit, time.Hour); !allowed {
		return false, retry
	}
	ipLimit := cfg.PerIPPerHour
	if ipLimit <= 0 {
		ipLimit = 10
	}
	ip := ""
	if s.deps.Audit != nil {
		ip = s.deps.Audit.HashIP(s.deps.Audit.ClientIP(r))
	}
	if allowed, retry := s.limiter.Allow("pw:ip:"+ip, ipLimit, time.Hour); !allowed {
		return false, retry
	}
	return true, 0
}

// auditPasswordFailure records one rejected self-service password change.
func (s *Server) auditPasswordFailure(r *http.Request, user *store.User, reason string) {
	entry := audit.EntryFromContext(r.Context())
	if entry == nil || user == nil {
		return
	}
	setAuditActor(entry, user)
	entry.SetType(audit.EventAccountPasswordChange).
		SetTarget("user", strconv.FormatInt(user.ID, 10), user.Email).
		SetResult(audit.ResultFailure).
		SetReason(reason)
}

// changePassword is shared by the account and admin settings pages. The
// confirmation field is checked on the server, so a missing or mismatched
// confirm value never changes the password.
func (s *Server) changePassword(w http.ResponseWriter, r *http.Request, user *store.User,
	renderError func(string), successURL string) {
	current := r.PostFormValue("current_password")
	newPass := r.PostFormValue("new_password")
	confirm := r.PostFormValue("confirm_password")

	if user == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if !s.deps.Auth.Authenticate(user, current) {
		s.auditPasswordFailure(r, user, "invalid_current_password")
		renderError("当前密码错误")
		return
	}
	if newPass != confirm {
		s.auditPasswordFailure(r, user, "confirm_mismatch")
		renderError("两次输入的新密码不一致")
		return
	}
	if err := auth.ValidatePassword(newPass); err != nil {
		s.auditPasswordFailure(r, user, "invalid_new_password")
		renderError(err.Error())
		return
	}
	hash, err := s.hasher.Hash(newPass)
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	ctx := r.Context()
	sess, _ := ctx.Value(ctxSession{}).(*store.Session)
	var keep []byte
	if sess != nil {
		keep = sess.IDHash
	}
	// Password update, one-time-token invalidation and session revocation are
	// one transaction: the response never reports success unless all three
	// committed.
	err = s.deps.Store.InTx(ctx, func(tx *store.Tx) error {
		if err := tx.Users().SetPassword(ctx, user.ID, hash, false); err != nil {
			return err
		}
		return revokeCredentialsTx(ctx, tx, user.ID, keep)
	})
	if err != nil {
		s.deps.Log.Error("change account password", slog.Any("error", err))
		if entry := audit.EntryFromContext(ctx); entry != nil {
			setAuditActor(entry, user)
			entry.SetType(audit.EventAccountPasswordChange).
				SetTarget("user", strconv.FormatInt(user.ID, 10), user.Email).
				SetResult(audit.ResultFailure).
				SetReason("store_error")
		}
		s.renderError(w, r, http.StatusInternalServerError, "密码修改失败，未做任何更改，请重试")
		return
	}

	if entry := audit.EntryFromContext(ctx); entry != nil {
		setAuditActor(entry, user)
		entry.SetType(audit.EventAccountPasswordChange).
			SetTarget("user", strconv.FormatInt(user.ID, 10), user.Email).
			SetResult(audit.ResultSuccess).
			SetBusiness("sessions_revoked", true)
	}
	_ = s.deps.Mail.EnqueueDirect(ctx, user.Email, "password_changed", map[string]any{
		"user_name":  user.Name,
		"changed_at": time.Now().Format("2006-01-02 15:04:05"),
	}, "")
	http.Redirect(w, r, successURL, http.StatusSeeOther)
}

func (s *Server) handleAccountNotifications(w http.ResponseWriter, r *http.Request) {
	user := s.sessionUser(r)
	if r.Method == http.MethodGet {
		http.Redirect(w, r, "/account/settings", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if user == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if !s.csrfValid(r) {
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	updates := r.PostFormValue("notify_updates") == "on"
	// notify_expiry is no longer exposed by the page; keep the stored value so
	// an older database preference is not silently rewritten.
	if err := s.deps.Store.Users().SetNotifications(r.Context(), user.ID, updates, user.NotifyExpiry); err != nil {
		s.deps.Log.Error("set account notifications", slog.Any("error", err))
		s.renderAccountSettings(w, r, "通知设置保存失败，请稍后重试")
		return
	}
	http.Redirect(w, r, "/account/settings?message=通知设置已保存", http.StatusSeeOther)
}

// maxPage caps the page query parameter so that (page-1)*limit cannot
// overflow int on large inputs.
const maxPage = 1_000_000

func parsePage(r *http.Request) int {
	return parsePageParam(r, "page")
}

func parseLimit(r *http.Request, def int) int {
	l, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if l < 1 {
		l = def
	}
	if l > 100 {
		l = 100
	}
	return l
}

func parseIDParamStr(s string) (int64, bool) {
	if s == "" {
		return 0, false
	}
	id, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return id, true
}
