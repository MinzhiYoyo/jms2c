package web

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"jms2c/internal/audit"
	"jms2c/internal/link"
	"jms2c/internal/store"
)

// adminLinkStats keys successful downloads and last success by link ID.
func (s *Server) adminLinkStats(ctx context.Context, actor *store.User, userID int64, cards []adminUserLinkCard) {
	if s.deps.LinkService == nil {
		return
	}
	stats, err := s.deps.LinkService.Stats(ctx, s.linkActor(actor), userID)
	if err != nil {
		s.deps.Log.Error("link stats", slog.Any("error", err))
		return
	}
	byID := make(map[int64]store.LinkStat, len(stats))
	for _, stat := range stats {
		byID[stat.LinkID] = stat
	}
	for i := range cards {
		if stat, ok := byID[cards[i].ID]; ok {
			cards[i].SuccessCount = stat.SuccessCount
			cards[i].LastSuccessAt = stat.LastSuccessAt
		}
	}
}

// adminLinkCards loads every link of one user with its artifact URLs and
// successful-download statistics for the admin actions page.
func (s *Server) adminLinkCards(ctx context.Context, actor, target *store.User, arts []store.Artifact) []adminUserLinkCard {
	if s.deps.LinkService == nil || target == nil {
		return nil
	}
	views, err := s.deps.LinkService.List(ctx, s.linkActor(actor), target.ID)
	if err != nil {
		s.deps.Log.Error("list admin links", slog.Any("error", err))
		return nil
	}
	cards := make([]adminUserLinkCard, 0, len(views))
	for _, v := range views {
		cards = append(cards, adminUserLinkCard{
			accountLinkCard: accountLinkCard{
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
			},
		})
	}
	s.adminLinkStats(ctx, actor, target.ID, cards)
	return cards
}

// adminLinkAudit writes one admin.link.* row. The target is the link row; the
// owning user and the default flag stay in detail for statistics.
func (s *Server) adminLinkAudit(r *http.Request, actor *store.User, target *store.User,
	auditType string, change link.Change, detail map[string]any) {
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
		SetBusiness("target_user_id", target.ID).
		SetBusiness("default", change.Link.IsDefault)
	for key, value := range detail {
		entry.SetBusiness(key, value)
	}
}

// renderAdminUserActionsStatus re-renders the actions page with a form error.
func (s *Server) renderAdminUserActionsStatus(w http.ResponseWriter, r *http.Request,
	target *store.User, status int, message string) {
	data := s.adminUserData(r, target)
	data["Error"] = message
	s.renderStatus(w, r, "jms_admin_user_actions.html", status, data)
}

// handleAdminLinksCreate handles POST /admin/users/{id}/links.
func (s *Server) handleAdminLinksCreate(w http.ResponseWriter, r *http.Request, target, actor *store.User) {
	if target.DeletedAt != nil {
		s.renderAdminUserActionsStatus(w, r, target, http.StatusConflict, "已删除账号不能新建直链，请先恢复账号")
		return
	}
	if linkNameHasControl(r.PostFormValue("name")) {
		s.renderAdminUserActionsStatus(w, r, target, http.StatusBadRequest, "链接名称不能包含控制字符")
		return
	}
	if allowed, retry := s.linkCreateAllowed(target.ID); !allowed {
		s.setRetryAfter(w, retry)
		s.renderAdminUserActionsStatus(w, r, target, http.StatusTooManyRequests, "创建过于频繁，请稍后再试")
		return
	}
	change, err := s.deps.LinkService.Create(r.Context(), s.linkActor(actor), target.ID, r.PostFormValue("name"))
	if err != nil {
		status, msg := linkMutationError(err)
		if status >= 500 {
			s.deps.Log.Error("create admin link", slog.Any("error", err))
		}
		if status == http.StatusNotFound {
			s.renderError(w, r, status, "Not Found")
			return
		}
		s.renderAdminUserActionsStatus(w, r, target, status, msg)
		return
	}
	count, _ := s.deps.Store.UserLinks().CountByUser(r.Context(), target.ID)
	s.adminLinkAudit(r, actor, target, audit.TypeAdminLinkCreate, change, map[string]any{
		"name":       change.Link.Name,
		"link_count": count,
	})
	s.redirect(w, r, "/admin/users/"+strconv.FormatInt(target.ID, 10)+"/actions#links")
}

// handleAdminLinkMutation handles one per-link admin operation. linkID must
// belong to target; the link service scopes every write by both IDs.
func (s *Server) handleAdminLinkMutation(w http.ResponseWriter, r *http.Request, target, actor *store.User,
	linkID int64, action string, alias bool) {
	ctx := r.Context()
	actorLink := s.linkActor(actor)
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
			s.renderAdminUserActionsStatus(w, r, target, http.StatusBadRequest, "链接名称不能包含控制字符")
			return
		}
		change, err = s.deps.LinkService.Rename(ctx, actorLink, target.ID, linkID, r.PostFormValue("name"))
		auditType = audit.TypeAdminLinkRename
		if change.Previous != nil {
			detail["old"] = change.Previous.Name
		}
		if change.Link != nil {
			detail["new"] = change.Link.Name
		}
	case "rotate":
		change, err = s.deps.LinkService.Rotate(ctx, actorLink, target.ID, linkID)
		auditType = audit.TypeAdminLinkRotate
		if change.Previous != nil {
			detail["old_version"] = change.Previous.TokenVersion
			detail["new_version"] = change.Previous.TokenVersion + 1
		}
	case "toggle":
		var previous *store.UserLink
		previous, err = s.deps.LinkService.Get(ctx, actorLink, target.ID, linkID)
		if err == nil {
			change, err = s.deps.LinkService.SetEnabled(ctx, actorLink, target.ID, linkID, !previous.UserEnabled)
			change.Previous = previous
		}
		auditType = audit.TypeAdminLinkToggle
		if previous != nil {
			detail["previous"] = previous.UserEnabled
			detail["enabled"] = !previous.UserEnabled
		}
	case "block", "unblock":
		if target.DeletedAt != nil {
			s.renderAdminUserActionsStatus(w, r, target, http.StatusConflict, "已删除账号不能封禁或解封直链，请先恢复账号")
			return
		}
		blocked := action == "block"
		var previous *store.UserLink
		previous, err = s.deps.LinkService.Get(ctx, actorLink, target.ID, linkID)
		if err == nil {
			change, err = s.deps.LinkService.SetBlocked(ctx, actorLink, target.ID, linkID, blocked)
			change.Previous = previous
		}
		auditType = audit.TypeAdminLinkBlock
		if action == "unblock" {
			auditType = audit.TypeAdminLinkUnblock
		}
		if previous != nil {
			detail["previous"] = previous.AdminBlocked
		}
	case "expiry":
		at, ok := s.parseLinkExpiry(r)
		if !ok {
			s.renderAdminUserActionsStatus(w, r, target, http.StatusBadRequest, "过期时间无效，必须是未来时间")
			return
		}
		var previous *store.UserLink
		previous, err = s.deps.LinkService.Get(ctx, actorLink, target.ID, linkID)
		if err == nil {
			change, err = s.deps.LinkService.SetExpiry(ctx, actorLink, target.ID, linkID, at)
			change.Previous = previous
		}
		auditType = audit.TypeAdminLinkExpirySet
		if previous != nil {
			detail["previous"] = previous.ExpiresAt
		}
		if at == nil {
			detail["expires_at"] = nil
		} else {
			detail["expires_at"] = *at
		}
	default:
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	if err != nil {
		status, msg := linkMutationError(err)
		if status >= 500 {
			s.deps.Log.Error("admin link action", slog.String("action", action), slog.Any("error", err))
		}
		if status == http.StatusNotFound {
			s.renderError(w, r, status, "Not Found")
			return
		}
		s.renderAdminUserActionsStatus(w, r, target, status, msg)
		return
	}
	s.adminLinkAudit(r, actor, target, auditType, change, detail)
	switch action {
	case "rotate":
		if s.deps.Mail != nil {
			_ = s.deps.Mail.EnqueueDirect(ctx, target.Email, "link_rotated", map[string]any{
				"user_name":   target.Name,
				"rotated_at":  time.Now().Format("2006-01-02 15:04:05"),
				"account_url": s.deps.Config.PublicURL("/account#links"),
			}, "")
		}
	case "block", "unblock":
		if s.deps.Mail != nil {
			template := "link_blocked"
			if action == "unblock" {
				template = "link_unblocked"
			}
			payload := map[string]any{
				"user_name":   target.Name,
				"account_url": s.deps.Config.PublicURL("/account#links"),
			}
			if action == "block" {
				payload["blocked_at"] = time.Now().Format("2006-01-02 15:04:05")
			} else {
				payload["unblocked_at"] = time.Now().Format("2006-01-02 15:04:05")
			}
			_ = s.deps.Mail.EnqueueDirect(ctx, target.Email, template, payload, "")
		}
	}
	s.redirect(w, r, "/admin/users/"+strconv.FormatInt(target.ID, 10)+"/actions#links")
}

// adminAliasLink resolves the default link for /admin/users/{id}/{action}.
func (s *Server) adminAliasLink(ctx context.Context, target *store.User) (*store.UserLink, error) {
	return s.deps.Store.UserLinks().GetDefault(ctx, target.ID)
}

// routeAdminLinkAction parses the part after /admin/users/{id}/.
func (s *Server) routeAdminLinkAction(w http.ResponseWriter, r *http.Request, target, actor *store.User, action string) bool {
	parts := splitPath(action)
	if len(parts) == 0 || parts[0] != "links" {
		return false
	}
	if len(parts) == 1 {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return true
		}
		s.handleAdminLinksCreate(w, r, target, actor)
		return true
	}
	if len(parts) != 3 {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return true
	}
	linkID, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || linkID <= 0 {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return true
	}
	s.handleAdminLinkMutation(w, r, target, actor, linkID, parts[2], false)
	return true
}

// routeAdminAliasAction handles the v0.7 default-link aliases. It returns true
// when action is one of them.
func (s *Server) routeAdminAliasAction(w http.ResponseWriter, r *http.Request, target, actor *store.User, action string) bool {
	switch action {
	case "rotate", "toggle", "block", "unblock", "expiry":
	default:
		return false
	}
	def, err := s.adminAliasLink(r.Context(), target)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.renderError(w, r, http.StatusNotFound, "Not Found")
			return true
		}
		s.deps.Log.Error("get default link", slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return true
	}
	s.handleAdminLinkMutation(w, r, target, actor, def.ID, action, true)
	return true
}

func splitPath(path string) []string {
	out := make([]string, 0, 4)
	start := 0
	for i := 0; i <= len(path); i++ {
		if i == len(path) || path[i] == '/' {
			if i > start {
				out = append(out, path[start:i])
			}
			start = i + 1
		}
	}
	return out
}
