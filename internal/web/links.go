package web

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"jms2c/internal/audit"
	"jms2c/internal/link"
	"jms2c/internal/store"
)

// linkURLView is one artifact URL derived from a user_links row. Tokens are
// built while rendering and never stored in audit rows or logs.
type linkURLView struct {
	Slug     string
	Filename string
	URL      string
}

// accountLinkCard is one link on /account. It carries display data only.
type accountLinkCard struct {
	ID            int64
	Name          string
	Status        string
	IsDefault     bool
	UserEnabled   bool
	AdminBlocked  bool
	ExpiresAt     *int64
	LastUsedAt    *int64
	LastRotatedAt *int64
	CreatedAt     int64
	URLs          []linkURLView
}

// adminUserLinkCard is one link row on /admin/users/{id}/actions.
type adminUserLinkCard struct {
	accountLinkCard
	SuccessCount  int
	LastSuccessAt *int64
}

func linkViewStatus(status string) string {
	switch status {
	case "ok":
		return "正常"
	case "off":
		return "已关闭"
	case "blocked":
		return "管理员封禁"
	case "expired":
		return "已过期"
	case "account":
		return "账号不可用"
	default:
		return status
	}
}

func linkViewTone(status string) string {
	switch status {
	case "ok":
		return "success"
	case "off", "expired":
		return "warning"
	case "blocked", "account":
		return "danger"
	default:
		return "neutral"
	}
}

func (s *Server) linkActor(user *store.User) link.Actor {
	if user == nil {
		return link.Actor{}
	}
	return link.Actor{UserID: user.ID, IsAdmin: user.IsAdmin()}
}

// linkTokenFor renders the v0.8 l{linkID}.{version} token for one row.
func (s *Server) linkTokenFor(linkID int64, version int) string {
	if s.deps.LinkService != nil {
		return s.deps.LinkService.TokenForLink(&store.UserLink{ID: linkID, TokenVersion: version})
	}
	if s.deps.Links != nil {
		return s.deps.Links.TokenForLink(linkID, version)
	}
	return ""
}

// buildLinkURLs renders one URL per current artifact for a link.
func (s *Server) buildLinkURLs(arts []store.Artifact, linkID int64, version int) []linkURLView {
	token := s.linkTokenFor(linkID, version)
	if token == "" {
		return nil
	}
	baseURL := s.deps.Config.PublicURL("/d")
	out := make([]linkURLView, 0, len(arts))
	for _, art := range arts {
		out = append(out, linkURLView{
			Slug:     art.Slug,
			Filename: art.Filename,
			URL:      baseURL + "/" + token + "/" + art.Slug,
		})
	}
	return out
}

// accountLinkCards loads the signed-in user's links and fills their URLs.
func (s *Server) accountLinkCards(ctx context.Context, user *store.User, arts []store.Artifact) ([]accountLinkCard, int, error) {
	if s.deps.LinkService == nil {
		return nil, 0, errors.New("link service is not configured")
	}
	views, err := s.deps.LinkService.List(ctx, s.linkActor(user), user.ID)
	if err != nil {
		return nil, 0, err
	}
	cards := make([]accountLinkCard, 0, len(views))
	for _, v := range views {
		cards = append(cards, accountLinkCard{
			ID:            v.ID,
			Name:          v.Name,
			Status:        v.Status,
			IsDefault:     v.IsDefault,
			UserEnabled:   v.UserEnabled,
			AdminBlocked:  v.AdminBlocked,
			ExpiresAt:     v.ExpiresAt,
			LastUsedAt:    v.LastUsedAt,
			LastRotatedAt: v.LastRotatedAt,
			CreatedAt:     v.CreatedAt,
			URLs:          s.buildLinkURLs(arts, v.ID, v.TokenVersion),
		})
	}
	return cards, len(cards), nil
}

// linkCreateAllowed applies security.links.create_per_hour per user. It also
// covers administrator-created links so the limit cannot be bypassed.
func (s *Server) linkCreateAllowed(userID int64) (bool, time.Duration) {
	limit := s.deps.Config.Security.Links.CreatePerHour
	if limit <= 0 || s.limiter == nil {
		return true, 0
	}
	return s.limiter.Allow("link:create:"+strconv.FormatInt(userID, 10), limit, time.Hour)
}

// linkNameHasControl rejects control characters before the store normalizes
func linkNameHasControl(name string) bool {
	return strings.IndexFunc(name, unicode.IsControl) >= 0
}

func (s *Server) setRetryAfter(w http.ResponseWriter, retry time.Duration) {
	seconds := int(retry.Seconds()) + 1
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
}

// linkMutationError maps link.Service errors to HTTP statuses and user-facing
func linkMutationError(err error) (int, string) {
	switch {
	case errors.Is(err, link.ErrInvalidName):
		return http.StatusBadRequest, "链接名称需为 1 到规定长度的字符，且不能包含控制字符"
	case errors.Is(err, link.ErrDuplicateName):
		return http.StatusConflict, "该名称已被本账号的其他链接使用"
	case errors.Is(err, link.ErrLimit):
		return http.StatusConflict, "已达到链接数量上限，请先禁用不再使用的链接"
	case errors.Is(err, link.ErrBlocked):
		return http.StatusConflict, "该链接已被管理员封禁，用户不能自行启用"
	case errors.Is(err, link.ErrExpiryInvalid):
		return http.StatusBadRequest, "过期时间必须是未来时间"
	case errors.Is(err, link.ErrForbidden), errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound, "Not Found"
	default:
		return http.StatusInternalServerError, "Internal Server Error"
	}
}

// auditLinkChange writes one account.link.* or admin.link.* row. It never
// records a token; only the link ID, name and version counters are stored.
func (s *Server) auditLinkChange(r *http.Request, actor *store.User, auditType string,
	change link.Change, detail map[string]any) {
	entry := audit.EntryFromContext(r.Context())
	if entry == nil || change.Link == nil {
		return
	}
	id := change.Link.ID
	setAuditActor(entry, actor)
	entry.SetType(auditType).
		SetTarget("user_link", strconv.FormatInt(id, 10), change.Link.Name).
		SetLinkID(&id).
		SetResult(audit.ResultOK).
		SetBusiness("link_id", id).
		SetBusiness("default", change.Link.IsDefault)
	for key, value := range detail {
		entry.SetBusiness(key, value)
	}
}

func (s *Server) auditLinkDenied(r *http.Request, actor *store.User, auditType, targetID, reason string) {
	entry := audit.EntryFromContext(r.Context())
	if entry == nil {
		return
	}
	setAuditActor(entry, actor)
	entry.SetType(auditType).
		SetTarget("user_link", targetID, "").
		SetResult(audit.ResultDenied).
		SetReason(reason)
}

// handleAccountLinks only redirects /account/links to the overview. R3 has a
func (s *Server) handleAccountLinks(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.redirect(w, r, "/account")
		return
	}
	s.renderError(w, r, http.StatusNotFound, "Not Found")
}

func (s *Server) accountLinkCount(ctx context.Context, user *store.User) int {
	if s.deps.LinkService == nil {
		return 0
	}
	views, err := s.deps.LinkService.List(ctx, s.linkActor(user), user.ID)
	if err != nil {
		return 0
	}
	return len(views)
}

// handleAccountLinkAction is the retired multi-link action endpoint. R3 only
// offers view, copy and a single account-wide reset.
func (s *Server) handleAccountLinkAction(w http.ResponseWriter, r *http.Request) {
	s.renderError(w, r, http.StatusNotFound, "Not Found")
}

// handleAccountLinkMutation performs one user-facing link operation. alias is
// true for the v0.7 compatibility routes.
func (s *Server) handleAccountLinkMutation(w http.ResponseWriter, r *http.Request, user *store.User,
	linkID int64, action string, alias bool) {
	ctx := r.Context()
	actor := s.linkActor(user)
	var (
		change    link.Change
		err       error
		auditType string
		detail    = map[string]any{}
	)
	if alias {
		detail["alias"] = true
	}
	switch action {
	case "rename":
		if linkNameHasControl(r.PostFormValue("name")) {
			s.renderAccountStatus(w, r, user, http.StatusBadRequest, "链接名称不能包含控制字符")
			return
		}
		change, err = s.deps.LinkService.Rename(ctx, actor, user.ID, linkID, r.PostFormValue("name"))
		auditType = audit.TypeAccountLinkRename
		if change.Previous != nil {
			detail["old"] = change.Previous.Name
		}
		if change.Link != nil {
			detail["new"] = change.Link.Name
		}
	case "rotate":
		change, err = s.deps.LinkService.Rotate(ctx, actor, user.ID, linkID)
		auditType = audit.TypeAccountLinkRotate
		if change.Previous != nil {
			detail["old_version"] = change.Previous.TokenVersion
			detail["new_version"] = change.Previous.TokenVersion + 1
		}
	case "toggle":
		var previous *store.UserLink
		previous, err = s.deps.LinkService.Get(ctx, actor, user.ID, linkID)
		if err == nil {
			change, err = s.deps.LinkService.SetEnabled(ctx, actor, user.ID, linkID, !previous.UserEnabled)
			change.Previous = previous
		}
		auditType = audit.TypeAccountLinkToggle
		if previous != nil {
			detail["previous"] = previous.UserEnabled
			detail["enabled"] = !previous.UserEnabled
		}
	default:
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	if err != nil {
		status, msg := linkMutationError(err)
		if status >= 500 {
			s.deps.Log.Error("account link action", slog.String("action", action), slog.Any("error", err))
		}
		if status == http.StatusNotFound {
			s.renderError(w, r, status, "Not Found")
			return
		}
		s.renderAccountStatus(w, r, user, status, msg)
		return
	}
	s.auditLinkChange(r, user, auditType, change, detail)
	if action == "rotate" && s.deps.Mail != nil {
		_ = s.deps.Mail.EnqueueDirect(ctx, user.Email, "link_rotated", map[string]any{
			"user_name":   user.Name,
			"rotated_at":  time.Now().Format("2006-01-02 15:04:05"),
			"account_url": s.deps.Config.PublicURL("/account#links"),
		}, "")
	}
	s.redirect(w, r, "/account#links")
}

// defaultLink resolves the default row used by the v0.7 compatibility routes.
func (s *Server) defaultLink(ctx context.Context, userID int64) (*store.UserLink, error) {
	return s.deps.Store.UserLinks().GetDefault(ctx, userID)
}

// handleAccountLinkToggle is retired: R3 has no per-link enable/disable.
func (s *Server) handleAccountLinkToggle(w http.ResponseWriter, r *http.Request) {
	s.renderError(w, r, http.StatusNotFound, "Not Found")
}

// handleAccountLinkExpiry is intentionally gone in v0.8: users cannot edit
func (s *Server) handleAccountLinkExpiry(w http.ResponseWriter, r *http.Request) {
	s.renderError(w, r, http.StatusNotFound, "Not Found")
}

// accountLinkNameLimit returns the configured display limit for inputs.
func (s *Server) accountLinkNameLimit() int {
	if s.deps.LinkService != nil {
		return s.deps.LinkService.Config().NameMaxLen
	}
	return s.deps.Config.Security.Links.NameMaxLen
}
