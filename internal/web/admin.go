package web

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"jms2c/internal/account"
	"jms2c/internal/audit"
	"jms2c/internal/auth"
	"jms2c/internal/auth/mfa"
	"jms2c/internal/geo"
	"jms2c/internal/job"
	"jms2c/internal/store"
)

// adminLinkView is one artifact subscription URL shown on the admin user page.
type adminLinkView struct {
	Artifact store.Artifact
	URL      string
}

// NFR-PERF-04).
const adminUserPageSize = 50

// adminOverviewUserLimit is intentionally above the 10-account deployment cap
// so the overview never paginates.
const adminOverviewUserLimit = 200

func (s *Server) handleAdmin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx := r.Context()
	stats, err := s.deps.Store.Stats(ctx)
	if err != nil {
		s.deps.Log.Error("admin stats", slog.Any("error", err))
	}
	todayStart, weekStart := s.dashboardWindows(time.Now())
	todayDownloads, _ := s.deps.Store.Downloads().CountSince(ctx, nil, todayStart)
	weekDownloads, _ := s.deps.Store.Downloads().CountSince(ctx, nil, weekStart)
	runs, _ := s.deps.Store.Runs().Recent(ctx, 5)
	failedEmails, _ := s.deps.Store.Emails().CountFailed(ctx)
	failedList, failedTotal := s.adminFailedEmailViewData(ctx)
	recentAudit, _, _ := s.deps.Store.Audit().List(ctx, store.AuditFilter{Limit: 5})

	// The friend-group deployment has a hard cap of 10 accounts, so the
	// overview intentionally has no search, filter or pagination controls.
	limit := adminOverviewUserLimit
	page := 1
	f := store.UserFilter{Limit: limit}
	users, total, err := s.deps.Store.Users().ListWithStats(ctx, f)
	if err != nil {
		s.deps.Log.Error("list users", slog.Any("error", err))
	}

	// The overview dialog is server-rendered; artifacts and tokens are loaded
	// once for the whole page instead of once per user.
	arts, err := s.deps.Store.Artifacts().List(ctx)
	if err != nil {
		s.deps.Log.Error("list admin artifacts", slog.Any("error", err))
	}
	now := time.Now().Unix()
	dialogs := make([]adminUserDialogView, 0, len(users))
	for _, row := range users {
		user := row.User
		dialogs = append(dialogs, adminUserDialogView{
			User:  &user,
			Links: s.adminLinks(ctx, arts, &user),
			Now:   now,
		})
	}

	s.render(w, r, "jms_admin.html", map[string]any{
		"Message":          r.URL.Query().Get("message"),
		"EmailReturnTo":    "/admin",
		"Stats":            stats,
		"TodayDownloads":   todayDownloads,
		"WeekDownloads":    weekDownloads,
		"RecentRuns":       runs,
		"FailedEmails":     failedEmails,
		"FailedEmailList":  failedList,
		"FailedEmailTotal": failedTotal,
		"RecentAudit":      recentAudit,
		"Users":            users,
		"UserDialogs":      dialogs,
		"AdminNodes":       s.adminNodeInventory(ctx, r.URL.Query().Get("nodes_job")),
		"AdminTraffic":     s.adminJobTraffic(ctx),
		"Total":            total,
		"Filter":           f,
		"Page":             page,
		"Pagination":       newPagination(r, total, page, limit),
		"Now":              now,
	})
	s.setAdminViewAudit(w, r, audit.TypeAdminDashboardView, "system", "dashboard", "dashboard")
}

func (s *Server) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		location := "/admin"
		if r.URL.RawQuery != "" {
			location += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, location, http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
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
		role := r.PostFormValue("role")
		if role != "admin" && role != "user" {
			role = "user"
		}
		if !validEmail(email) || name == "" {
			s.renderError(w, r, http.StatusBadRequest, "邮箱或姓名无效")
			return
		}

		actor := s.sessionUser(r)
		ctx := r.Context()
		var newUser *store.User
		err := s.deps.Store.InTx(ctx, func(tx *store.Tx) error {
			u := &store.User{Email: email, Name: name, Role: role}
			if err := tx.Users().Create(ctx, u); err != nil {
				if store.IsUniqueViolation(err) {
					return errUniqueViolation
				}
				return err
			}
			raw, err := s.deps.Auth.CreateOneTimeToken(ctx, tx, u.ID, auth.TokenPurposeInvite)
			if err != nil {
				return err
			}
			payload := map[string]any{
				"user_name":  u.Name,
				"invite_url": s.deps.Config.PublicURL("/invite?token=" + raw),
				"expires_at": time.Now().Add(time.Duration(s.deps.Config.Security.InviteTTLHours) * time.Hour).Format("2006-01-02 15:04"),
			}
			if err := s.deps.Mail.Enqueue(ctx, tx, u.Email, "invite", payload, ""); err != nil {
				return err
			}
			newUser = u
			return nil
		})
		if err != nil {
			if errors.Is(err, errUniqueViolation) {
				s.renderError(w, r, http.StatusConflict, "邮箱已存在")
				return
			}
			s.deps.Log.Error("create user", slog.Any("error", err))
			s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		s.adminAudit(r, actor, adminActionUserCreated, "user", newUser.ID, map[string]any{
			"email": newUser.Email,
			"name":  newUser.Name,
			"role":  newUser.Role,
		})
		http.Redirect(w, r, "/admin", http.StatusSeeOther)
		return
	}
	http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
}

var errUniqueViolation = errors.New("unique violation")

func (s *Server) handleAdminUserActions(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	prefix := "/admin/users/"
	if !strings.HasPrefix(path, prefix) {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}

	idStr, action, ok := parseIDAction(path, prefix)
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	ctx := r.Context()

	if r.Method == http.MethodGet {
		// The full overview page is gone: /admin/users/{id} redirects to the
		// overview page, where the read-only dialog lives.
		if action == "" {
			http.Redirect(w, r, "/admin", http.StatusSeeOther)
			return
		}
		if action != "actions" {
			s.renderError(w, r, http.StatusNotFound, "Not Found")
			return
		}
		user, err := s.deps.Store.Users().GetByIDAny(ctx, idStr)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				s.renderError(w, r, http.StatusNotFound, "Not Found")
				return
			}
			s.deps.Log.Error("get user", slog.Any("error", err))
			s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		data := s.adminUserData(r, user)
		switch r.URL.Query().Get("impersonation") {
		case "expired":
			data["Notice"] = "冒充查看已到期并结束。"
		case "target_inactive":
			data["Notice"] = "目标账号不可用，冒充查看已结束。"
		}
		s.render(w, r, "jms_admin_user_actions.html", data)
		s.setAdminViewAudit(w, r, audit.TypeAdminUserView, "user", strconv.FormatInt(user.ID, 10), user.Email)
		return
	}

	if r.Method == http.MethodPost || r.Method == http.MethodDelete {
		if action == "impersonate" && r.Method == http.MethodPost {
			s.handleAdminImpersonateStart(w, r, strconv.FormatInt(idStr, 10))
			return
		}
		if !s.csrfValid(r) {
			s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
			return
		}
		if r.Method == http.MethodDelete && action == "" {
			action = "delete"
		}
		if action == "" {
			s.renderError(w, r, http.StatusNotFound, "Not Found")
			return
		}
		actor := s.sessionUser(r)
		target, err := s.deps.Store.Users().GetByIDAny(ctx, idStr)
		if errors.Is(err, store.ErrNotFound) {
			s.renderError(w, r, http.StatusNotFound, "Not Found")
			return
		}
		if err != nil {
			s.deps.Log.Error("get target user", slog.Any("error", err))
			s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		if splitAction := splitPath(action); len(splitAction) > 0 && splitAction[0] == "links" {
			s.routeAdminLinkAction(w, r, target, actor, action)
			return
		}
		if splitAction := splitPath(action); len(splitAction) > 0 && splitAction[0] == "identities" {
			s.handleAdminIdentityUnbind(w, r, target, actor, splitAction)
			return
		}
		if s.routeAdminAliasAction(w, r, target, actor, action) {
			return
		}
		s.handleAdminUserAction(w, r, idStr, action, actor)
		return
	}

	http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
}

// adminUserDialogView is one server-rendered read-only overview dialog on the
// admin dashboard. It carries only display data; the dialog has no forms.
type adminUserDialogView struct {
	User  *store.User
	Links []adminLinkView
	Now   int64
}

// adminUserData builds the view model for the user actions page.
func (s *Server) adminUserData(r *http.Request, user *store.User) map[string]any {
	ctx := r.Context()
	arts, err := s.deps.Store.Artifacts().List(ctx)
	if err != nil {
		s.deps.Log.Error("list admin artifacts", slog.Any("error", err))
	}
	actor := &store.User{Role: "admin"}
	limit := s.deps.Config.Security.Links.MaxPerUser
	if limit <= 0 {
		limit = 10
	}
	linkCards := s.adminLinkCards(ctx, actor, user, arts)

	var totpStatus *mfa.Status
	var canReset2FA bool
	mfaSvc := s.mfaService()
	if mfaSvc != nil && user.ID > 0 {
		if status, err := mfaSvc.Status(ctx, user.ID); err == nil {
			totpStatus = &status
		} else {
			s.deps.Log.Error("load admin totp status", slog.Int64("user_id", user.ID), slog.Any("error", err))
		}
	}
	if current := s.sessionUser(r); current != nil && current.ID == user.ID {
		canReset2FA = false
	} else if mfaSvc != nil && user.DeletedAt == nil {
		canReset2FA = true
	}
	prefs := s.notificationPrefsFor(ctx, user)
	data := map[string]any{
		"TargetUser":           user,
		"NotifyWeeklyDigest":   prefs.WeeklyDigest,
		"NotifyNodeDiff":       prefs.NodeDiff,
		"NodeDiffEditable":     prefs.NodeDiffEditable,
		"Links":                s.adminLinks(ctx, arts, user),
		"LinkCards":            linkCards,
		"LinkCount":            len(linkCards),
		"MaxLinks":             limit,
		"LinkNameMax":          s.accountLinkNameLimit(),
		"CanCreateLink":        len(linkCards) < limit,
		"ImpersonationEnabled": s.impersonationAvailable(user),
		"TOTP":                 totpStatus,
		"TargetIsSelf":         s.sessionUser(r) != nil && s.sessionUser(r).ID == user.ID,
		"CanReset2FA":          canReset2FA,
		"OIDCIdentities":       s.adminIdentityViews(ctx, user),
		"OIDCEnabled":          s.deps.OIDC != nil && s.deps.OIDC.Enabled(),
		"Now":                  time.Now().Unix(),
	}
	for key, value := range s.adminUserQuotaData(ctx, user) {
		data[key] = value
	}
	return data
}

// adminLinks builds one direct link per artifact for a target user using the
// default link's new token. The artifacts slice is loaded once per page.
func (s *Server) adminLinks(ctx context.Context, arts []store.Artifact, user *store.User) []adminLinkView {
	if user == nil {
		return nil
	}
	token := ""
	if def, err := s.deps.Store.UserLinks().GetDefault(ctx, user.ID); err == nil {
		token = s.linkTokenFor(def.ID, def.TokenVersion)
	}
	if token == "" && s.deps.Links != nil {
		// Pre-migration or missing default row: keep the v0.5 token visible.
		token = s.deps.Links.Token(user.ID, user.LinkVersion)
	}
	baseURL := s.deps.Config.PublicURL("/d")
	links := make([]adminLinkView, 0, len(arts))
	for _, a := range arts {
		links = append(links, adminLinkView{
			Artifact: a,
			URL:      baseURL + "/" + token + "/" + a.Slug,
		})
	}
	return links
}

func (s *Server) handleAdminUserAction(w http.ResponseWriter, r *http.Request, userID int64, action string, actor *store.User) {
	ctx := r.Context()

	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid form")
		return
	}

	target, err := s.deps.Store.Users().GetByIDAny(ctx, userID)
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	if err != nil {
		s.deps.Log.Error("get target user", slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}

	redirectToUser := func() {
		http.Redirect(w, r, "/admin/users/"+strconv.FormatInt(target.ID, 10), http.StatusSeeOther)
	}

	switch action {
	case "disable":
		updated, err := s.deps.Account.Disable(ctx, actor.ID, target.ID)
		if err != nil {
			s.renderAccountActionError(w, r, actor, target, action, err)
			return
		}
		s.adminAudit(r, actor, adminActionUserDisabled, "user", target.ID, map[string]any{
			"previous_status": target.Status,
			"next_status":     updated.Status,
			"email":           updated.Email,
			"reason":          "admin_action",
		})
		s.enqueueAccountMail(ctx, updated.Email, "account_disabled", map[string]any{
			"user_name":   updated.Name,
			"disabled_at": time.Now().Format("2006-01-02 15:04:05"),
		})
		redirectToUser()
		return

	case "enable":
		updated, err := s.deps.Account.Enable(ctx, actor.ID, target.ID)
		if err != nil {
			s.renderAccountActionError(w, r, actor, target, action, err)
			return
		}
		s.adminAudit(r, actor, adminActionUserEnabled, "user", target.ID, map[string]any{
			"previous_status": target.Status,
			"next_status":     updated.Status,
			"email":           updated.Email,
			"reason":          "admin_action",
		})
		s.enqueueAccountMail(ctx, updated.Email, "account_enabled", map[string]any{
			"user_name":  updated.Name,
			"enabled_at": time.Now().Format("2006-01-02 15:04:05"),
		})
		redirectToUser()
		return

	case "delete":
		updated, err := s.deps.Account.Delete(ctx, actor.ID, target.ID)
		if err != nil {
			s.renderAccountActionError(w, r, actor, target, action, err)
			return
		}
		s.adminAudit(r, actor, adminActionUserDeleted, "user", target.ID, map[string]any{
			"previous_status":     target.Status,
			"next_status":         updated.Status,
			"deleted_from_status": target.Status,
			"email":               updated.Email,
			"reason":              "admin_action",
		})
		redirectToUser()
		return

	case "restore":
		restoreEmail := strings.TrimSpace(r.PostFormValue("new_email"))
		if restoreEmail == "" {
			restoreEmail = strings.TrimSpace(r.PostFormValue("email"))
		}
		updated, err := s.deps.Account.Restore(ctx, actor.ID, target.ID, restoreEmail)
		if err != nil {
			s.renderAccountActionError(w, r, actor, target, action, err)
			return
		}
		s.adminAudit(r, actor, adminActionUserRestored, "user", target.ID, map[string]any{
			"previous_status": "deleted",
			"next_status":     updated.Status,
			"previous_email":  target.Email,
			"email":           updated.Email,
			"email_changed":   target.Email != updated.Email,
			"reason":          "admin_action",
		})
		if updated.Status == "invited" {
			if err := s.issueInvite(ctx, updated); err != nil {
				s.deps.Log.Error("restore invite", slog.Any("error", err))
			}
		}
		redirectToUser()
		return

	case "block":
		updated, err := s.deps.Account.BlockLink(ctx, actor.ID, target.ID)
		if err != nil {
			s.renderAccountActionError(w, r, actor, target, action, err)
			return
		}
		s.adminAudit(r, actor, adminActionLinkBlocked, "user", target.ID, map[string]any{
			"previous_status":  target.Status,
			"next_status":      updated.Status,
			"email":            updated.Email,
			"admin_blocked":    updated.AdminBlocked,
			"previous_blocked": target.AdminBlocked,
			"reason":           "admin_action",
		})
		s.enqueueAccountMail(ctx, updated.Email, "link_blocked", map[string]any{
			"user_name":   updated.Name,
			"blocked_at":  time.Now().Format("2006-01-02 15:04:05"),
			"account_url": s.deps.Config.PublicURL("/account#links"),
		})
		redirectToUser()
		return

	case "unblock":
		updated, err := s.deps.Account.UnblockLink(ctx, actor.ID, target.ID)
		if err != nil {
			s.renderAccountActionError(w, r, actor, target, action, err)
			return
		}
		s.adminAudit(r, actor, adminActionLinkUnblocked, "user", target.ID, map[string]any{
			"previous_status":  target.Status,
			"next_status":      updated.Status,
			"email":            updated.Email,
			"admin_blocked":    updated.AdminBlocked,
			"previous_blocked": target.AdminBlocked,
			"reason":           "admin_action",
		})
		s.enqueueAccountMail(ctx, updated.Email, "link_unblocked", map[string]any{
			"user_name":    updated.Name,
			"unblocked_at": time.Now().Format("2006-01-02 15:04:05"),
			"account_url":  s.deps.Config.PublicURL("/account#links"),
		})
		redirectToUser()
		return

	case "invite":
		if !adminInviteTarget(target) {
			s.adminAuditDenied(r, actor, adminActionUserReinvited, target, "invalid_status", map[string]any{
				"email":  target.Email,
				"status": target.Status,
			})
			s.renderError(w, r, http.StatusConflict, "只有待接受邀请的账号可以重发邀请")
			return
		}
		if err := s.issueInvite(ctx, target); err != nil {
			s.deps.Log.Error("reinvite", slog.Any("error", err))
			s.adminAuditFailed(r, actor, adminActionUserReinvited, target, "store_error", map[string]any{
				"email": target.Email,
			})
			s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		s.adminAudit(r, actor, adminActionUserReinvited, "user", target.ID, map[string]any{
			"email":            target.Email,
			"invite_ttl_hours": s.deps.Config.Security.InviteTTLHours,
		})
		redirectToUser()
		return

	case "reset":
		if !adminResetTarget(target) {
			s.adminAuditDenied(r, actor, adminActionUserResetSent, target, "invalid_status", map[string]any{
				"email":  target.Email,
				"status": target.Status,
			})
			s.renderError(w, r, http.StatusConflict, "只有正常使用的账号可以发送重置邮件")
			return
		}
		err := s.deps.Store.InTx(ctx, func(tx *store.Tx) error {
			if err := tx.Tokens().InvalidateUserPurpose(ctx, target.ID, auth.TokenPurposeReset); err != nil {
				return err
			}
			raw, err := s.deps.Auth.CreateOneTimeToken(ctx, tx, target.ID, auth.TokenPurposeReset)
			if err != nil {
				return err
			}
			payload := map[string]any{
				"user_name":  target.Name,
				"reset_url":  s.deps.Config.PublicURL("/reset?token=" + raw),
				"expires_at": time.Now().Add(time.Duration(s.deps.Config.Security.ResetTTLMinutes) * time.Minute).Format("2006-01-02 15:04"),
			}
			return s.deps.Mail.Enqueue(ctx, tx, target.Email, "reset", payload, "")
		})
		if err != nil {
			s.deps.Log.Error("admin reset", slog.Any("error", err))
			s.adminAuditFailed(r, actor, adminActionUserResetSent, target, "store_error", map[string]any{
				"email": target.Email,
			})
			s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		s.adminAudit(r, actor, adminActionUserResetSent, "user", target.ID, map[string]any{
			"email":             target.Email,
			"reset_ttl_minutes": s.deps.Config.Security.ResetTTLMinutes,
		})
		redirectToUser()
		return

	case "rotate":
		now := time.Now().Unix()
		_ = s.deps.Store.Users().SetLinkVersion(ctx, target.ID, target.LinkVersion+1, &now)
		s.adminAudit(r, actor, adminActionLinkRotated, "user", target.ID, map[string]any{
			"old_version": target.LinkVersion,
			"new_version": target.LinkVersion + 1,
		})
		_ = s.deps.Mail.EnqueueDirect(ctx, target.Email, "link_rotated", map[string]any{
			"user_name":   target.Name,
			"rotated_at":  time.Now().Format("2006-01-02 15:04:05"),
			"account_url": s.deps.Config.PublicURL("/account#links"),
		}, "")
		redirectToUser()
		return

	case "expiry":
		at, ok := s.parseLinkExpiry(r)
		if !ok {
			s.renderError(w, r, http.StatusBadRequest, "过期时间无效，必须是未来时间")
			return
		}
		if err := s.deps.Store.Users().SetLinkExpiry(ctx, target.ID, at); err != nil {
			s.deps.Log.Error("set link expiry", slog.Any("error", err))
			s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		previous := any(nil)
		if target.LinkExpiresAt != nil {
			previous = *target.LinkExpiresAt
		}
		expiresAt := any(nil)
		if at != nil {
			expiresAt = *at
		}
		s.adminAudit(r, actor, adminActionLinkExpirySet, "user", target.ID, map[string]any{
			"previous":   previous,
			"expires_at": expiresAt,
		})
		redirectToUser()
		return

	case "toggle":
		enabled := !target.UserEnabled
		_ = s.deps.Store.Users().SetUserEnabled(ctx, target.ID, enabled)
		s.adminAudit(r, actor, adminActionLinkToggled, "user", target.ID, map[string]any{
			"previous": target.UserEnabled,
			"enabled":  enabled,
		})
		redirectToUser()
		return

	case "email":
		email := strings.ToLower(strings.TrimSpace(r.PostFormValue("email")))
		if !validEmail(email) {
			s.renderError(w, r, http.StatusBadRequest, "Invalid email")
			return
		}
		oldEmail := target.Email
		updated, err := s.deps.Account.ChangeEmail(ctx, actor.ID, target.ID, email)
		if err != nil {
			s.renderAccountActionError(w, r, actor, target, action, err)
			return
		}
		s.adminAudit(r, actor, adminActionUserEmailChanged, "user", target.ID, map[string]any{
			"old":              oldEmail,
			"new":              updated.Email,
			"sessions_revoked": oldEmail != updated.Email,
		})
		redirectToUser()
		return

	case "role":
		role := r.PostFormValue("role")
		if role != "admin" && role != "user" {
			s.renderError(w, r, http.StatusBadRequest, "Invalid role")
			return
		}
		updated, err := s.deps.Account.SetRole(ctx, actor.ID, target.ID, role)
		if err != nil {
			s.renderAccountActionError(w, r, actor, target, action, err)
			return
		}
		s.adminAudit(r, actor, adminActionUserRoleChanged, "user", target.ID, map[string]any{
			"old":              target.Role,
			"new":              updated.Role,
			"sessions_revoked": target.Role != updated.Role,
		})
		redirectToUser()
		return

	case "notifications":
		updates := r.PostFormValue("notify_updates") == "on"
		expiry := r.PostFormValue("notify_expiry") == "on"
		weekly := r.PostFormValue("notify_weekly_digest") == "on"
		nodeDiff := r.PostFormValue("notify_node_diff") == "on"
		nodeDiffEditable := r.PostFormValue("node_diff_editable") == "1"
		current := s.notificationPrefsFor(ctx, target)
		previous := map[string]any{
			"notify_updates":       target.NotifyUpdates,
			"notify_expiry":        target.NotifyExpiry,
			"notify_weekly_digest": current.WeeklyDigest,
			"notify_node_diff":     current.NodeDiff,
		}
		effectiveNodeDiff, err := s.applyNotificationPrefs(ctx, target.ID, updates, expiry, weekly, nodeDiff, nodeDiffEditable, current)
		if err != nil {
			s.deps.Log.Error("set admin user notifications", slog.Int64("user_id", target.ID), slog.Any("error", err))
			s.renderError(w, r, http.StatusInternalServerError, "通知设置保存失败")
			return
		}
		s.adminAudit(r, actor, adminActionUserNotificationsChanged, "user", target.ID, map[string]any{
			"previous":             previous,
			"notify_updates":       updates,
			"notify_expiry":        expiry,
			"notify_weekly_digest": weekly,
			"notify_node_diff":     effectiveNodeDiff,
		})
		redirectToUser()
		return

	case "2fa/reset":
		s.handleAdmin2FAReset(w, r, target, actor)
		return
	}

	s.renderError(w, r, http.StatusNotFound, "Not Found")
}

// issueInvite creates and emails a fresh invite token for target. It is shared
// by the admin reinvite action and by restoring an account to invited.
func (s *Server) issueInvite(ctx context.Context, target *store.User) error {
	return s.deps.Store.InTx(ctx, func(tx *store.Tx) error {
		if err := tx.Tokens().InvalidateUserPurpose(ctx, target.ID, auth.TokenPurposeInvite); err != nil {
			return err
		}
		raw, err := s.deps.Auth.CreateOneTimeToken(ctx, tx, target.ID, auth.TokenPurposeInvite)
		if err != nil {
			return err
		}
		payload := map[string]any{
			"user_name":  target.Name,
			"invite_url": s.deps.Config.PublicURL("/invite?token=" + raw),
			"expires_at": time.Now().Add(time.Duration(s.deps.Config.Security.InviteTTLHours) * time.Hour).Format("2006-01-02 15:04"),
		}
		return s.deps.Mail.Enqueue(ctx, tx, target.Email, "invite", payload, "")
	})
}

// enqueueAccountMail sends a security notification without failing the account
// mutation if the outbox insert fails. Mail failures remain visible in logs and
// the outbox retry path.
func (s *Server) enqueueAccountMail(ctx context.Context, to, template string, payload map[string]any) {
	if s.deps.Mail == nil || to == "" {
		return
	}
	if err := s.deps.Mail.EnqueueDirect(ctx, to, template, payload, ""); err != nil {
		s.deps.Log.Error("enqueue account mail", slog.String("template", template), slog.Any("error", err))
	}
}

// renderAccountActionError maps account lifecycle errors to the page statuses
// also writes a denied audit row (§5.6).
func (s *Server) renderAccountActionError(w http.ResponseWriter, r *http.Request, actor, target *store.User, action string, err error) {
	switch {
	case errors.Is(err, account.ErrLastAdmin):
		s.adminAuditDenied(r, actor, accountActionAudit(action), target, "last_admin", map[string]any{
			"previous_status": target.Status,
			"email":           target.Email,
		})
		s.renderError(w, r, http.StatusConflict, err.Error())
	case errors.Is(err, account.ErrAlreadyDeleted), errors.Is(err, account.ErrInvalidState):
		s.renderError(w, r, http.StatusConflict, err.Error())
	case errors.Is(err, account.ErrEmailConflict):
		s.renderError(w, r, http.StatusConflict, err.Error())
	case errors.Is(err, account.ErrInvalidEmail):
		s.renderError(w, r, http.StatusUnprocessableEntity, err.Error())
	case errors.Is(err, account.ErrInvalidRole):
		s.renderError(w, r, http.StatusUnprocessableEntity, err.Error())
	case errors.Is(err, store.ErrNotFound):
		s.renderError(w, r, http.StatusNotFound, "Not Found")
	default:
		s.deps.Log.Error("admin account action", slog.String("action", action), slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
	}
}

// adminAuditDenied records a rejected administrative action on the request's
// unified audit entry.
func (s *Server) adminAuditDenied(r *http.Request, actor *store.User, action adminAuditAction, target *store.User, reason string, detail map[string]any) {
	entry := audit.EntryFromContext(r.Context())
	if entry == nil {
		return
	}
	setAuditActor(entry, actor)
	entry.SetType(action.auditType()).
		SetTarget("user", strconv.FormatInt(target.ID, 10), target.Email).
		SetResult(audit.ResultDenied).
		SetReason(reason)
	for key, value := range detail {
		entry.SetBusiness(key, value)
	}
}

// adminAuditFailed records an administrative action that passed authorization
// but failed before it could take effect. A failed transaction must never be
// reported as a successful audit row.
func (s *Server) adminAuditFailed(r *http.Request, actor *store.User, action adminAuditAction, target *store.User, reason string, detail map[string]any) {
	entry := audit.EntryFromContext(r.Context())
	if entry == nil || target == nil {
		return
	}
	setAuditActor(entry, actor)
	entry.SetType(action.auditType()).
		SetTarget("user", strconv.FormatInt(target.ID, 10), target.Email).
		SetResult(audit.ResultFailed).
		SetReason(reason)
	for key, value := range detail {
		entry.SetBusiness(key, value)
	}
}

// adminInviteTarget reports whether the admin may resend an invite. An invite
// link only makes sense while the account is waiting for its first login.
func adminInviteTarget(target *store.User) bool {
	return target != nil && target.DeletedAt == nil && target.Status == "invited"
}

// adminResetTarget reports whether the admin may send a password reset link.
// Only active accounts have a password to reset; invited accounts must accept
// their invitation instead, and disabled or deleted accounts must not receive a
// working reset link.
func adminResetTarget(target *store.User) bool {
	return target != nil && target.DeletedAt == nil && target.Status == "active"
}

// accountActionAudit maps a lifecycle action name to its catalog audit type.
func accountActionAudit(action string) adminAuditAction {
	switch action {
	case "disable":
		return adminActionUserDisabled
	case "enable":
		return adminActionUserEnabled
	case "delete":
		return adminActionUserDeleted
	case "restore":
		return adminActionUserRestored
	case "block":
		return adminActionLinkBlocked
	case "unblock":
		return adminActionLinkUnblocked
	case "role":
		return adminActionUserRoleChanged
	default:
		return adminAuditAction(action)
	}
}

// adminAuditAction is a legacy admin action name. adminAudit maps it to the
type adminAuditAction string

const (
	adminActionUserCreated              adminAuditAction = "user_created"
	adminActionUserDisabled             adminAuditAction = "user_disabled"
	adminActionUserEnabled              adminAuditAction = "user_enabled"
	adminActionUserDeleted              adminAuditAction = "user_deleted"
	adminActionUserRestored             adminAuditAction = "user_restored"
	adminActionUserReinvited            adminAuditAction = "user_reinvited"
	adminActionUserResetSent            adminAuditAction = "user_reset_sent"
	adminActionUserEmailChanged         adminAuditAction = "user_email_changed"
	adminActionUserRoleChanged          adminAuditAction = "user_role_changed"
	adminActionUserNotificationsChanged adminAuditAction = "user_notifications_changed"
	adminActionLinkRotated              adminAuditAction = "link_rotated"
	adminActionLinkExpirySet            adminAuditAction = "link_expiry_changed"
	adminActionLinkToggled              adminAuditAction = "link_toggled"
	adminActionLinkBlocked              adminAuditAction = "link_blocked"
	adminActionLinkUnblocked            adminAuditAction = "link_unblocked"
	adminActionEmailRetried             adminAuditAction = "email_retried"
)

// adminAuditTypes maps legacy action names to the unified catalog. Aliases
// accepted by the data migration are kept here as well.
var adminAuditTypes = map[adminAuditAction]string{
	adminActionUserCreated:              audit.TypeAdminUserCreate,
	adminActionUserDisabled:             audit.TypeAdminUserDisable,
	adminActionUserEnabled:              audit.TypeAdminUserEnable,
	adminActionUserDeleted:              audit.TypeAdminUserDelete,
	adminActionUserRestored:             audit.TypeAdminUserRestore,
	"user_invited":                      audit.TypeAdminUserInviteResend,
	adminActionUserReinvited:            audit.TypeAdminUserInviteResend,
	"user_password_reset_sent":          audit.TypeAdminUserPasswordResetSend,
	adminActionUserResetSent:            audit.TypeAdminUserPasswordResetSend,
	adminActionUserEmailChanged:         audit.TypeAdminUserEmailChange,
	adminActionUserRoleChanged:          audit.TypeAdminUserRoleChange,
	adminActionUserNotificationsChanged: audit.TypeAdminUserNotificationsChange,
	adminActionLinkRotated:              audit.TypeAdminLinkRotate,
	adminActionLinkExpirySet:            audit.TypeAdminLinkExpirySet,
	adminActionLinkToggled:              audit.TypeAdminLinkToggle,
	adminActionLinkBlocked:              audit.TypeAdminLinkBlock,
	adminActionLinkUnblocked:            audit.TypeAdminLinkUnblock,
	adminActionEmailRetried:             audit.TypeSystemEmailRetry,
}

func (a adminAuditAction) auditType() string {
	if auditType, ok := adminAuditTypes[a]; ok {
		return auditType
	}
	return "legacy." + string(a)
}

// adminAudit records one admin action on the request's unified audit entry.
func (s *Server) adminAudit(r *http.Request, actor *store.User, action adminAuditAction, targetType string, targetID int64, detail ...map[string]any) {
	entry := audit.EntryFromContext(r.Context())
	if entry == nil {
		return
	}
	setAuditActor(entry, actor)
	entry.SetType(action.auditType()).
		SetTarget(targetType, strconv.FormatInt(targetID, 10), "").
		SetResult(audit.ResultOK)
	if len(detail) > 0 {
		for key, value := range detail[0] {
			entry.SetBusiness(key, value)
		}
	}
	if _, ok := adminAuditTypes[action]; !ok {
		entry.SetBusiness("legacy_action", string(action))
	}
}

// setAdminViewAudit marks a successfully rendered GET page with its §5.3 view
// type. Operation handlers keep the type they already set.
func (s *Server) setAdminViewAudit(w http.ResponseWriter, r *http.Request, auditType, targetType, targetID, targetLabel string) {
	if r.Method != http.MethodGet {
		return
	}
	if recorder, ok := w.(*responseWriter); ok && recorder.status != http.StatusOK {
		return
	}
	entry := audit.EntryFromContext(r.Context())
	if entry == nil || entry.AuditType != "" {
		return
	}
	entry.SetType(auditType).
		SetTarget(targetType, targetID, targetLabel).
		SetResult(audit.ResultOK)
}

// ---------------------------------------------------------------------------
// Admin audit / settings and legacy redirects
// ---------------------------------------------------------------------------

// script may request a different page size through the per query parameter;
// the server clamps it to this range.
const (
	adminAuditPerDefault = 15
	adminAuditPerMin     = 8
	adminAuditPerMax     = 100
)

const (
	auditExportMaxRows   = 100000
	auditExportMaxBytes  = 100 * 1024 * 1024
	auditExportBatchRows = 200 // store.auditLogMaxLimit caps larger pages.
	auditExportPerMinute = 3
)

// auditExportHeader is the stable CSV column order. It intentionally excludes
// request headers and credentials; detail_json is already redacted upstream.
func auditExportHeader() []string {
	return []string{
		"id", "created_at", "audit_type", "actor_id", "actor_role",
		"actor_email", "ip", "method", "path", "status_code", "result",
		"reason", "target_type", "target_id", "request_id", "source",
		"detail_json",
	}
}

// adminJobScheduleView is one editable job schedule card on /admin/settings.
type adminJobScheduleView struct {
	Name     string
	Slug     string
	Filename string

	Cron        string
	ConfigCron  string
	StoredCron  string
	Timezone    string
	Source      string
	SourceLabel string
	Revision    int64

	NextRun    string
	LastRun    string
	LastResult string

	Paused        bool
	ManualOnly    bool
	ConfigInvalid bool

	FormCron    string
	FormEnabled bool
}

// adminOrphanScheduleView is a job_schedules row whose job is no longer in
// config.yaml. It stays visible so the administrator can delete it.
type adminOrphanScheduleView struct {
	Name     string
	Cron     string
	Timezone string
	Revision int64
	Enabled  bool
}

// adminScheduleFormState carries submitted values back to the settings page
// after a 422 or 409 so the administrator does not lose the input.
type adminScheduleFormState struct {
	JobName  string
	Cron     string
	Timezone string
	Enabled  bool
}

// handleAdminAudit renders the unified audit page. Downloads are the
func (s *Server) handleAdminAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx := r.Context()
	q := r.URL.Query()
	page := parsePage(r)
	per := parseAuditPer(r)

	auditType := strings.TrimSpace(q.Get("type"))
	switch auditType {
	case "download", "auth", "admin.user", "admin.link", "admin.geo", "admin.naming", "admin.audit", "upstream", "system", "security":
		// The form and legacy /admin/downloads use the bare category name;
		// AuditLogFilter treats a trailing dot as a prefix match.
		auditType += "."
	}

	f := store.AuditLogFilter{
		AuditType:  auditType,
		Result:     strings.TrimSpace(q.Get("result")),
		TargetType: strings.TrimSpace(q.Get("target_type")),
		TargetID:   strings.TrimSpace(q.Get("target_id")),
		RequestID:  strings.TrimSpace(q.Get("request_id")),
		IP:         strings.TrimSpace(q.Get("ip")),
		Source:     strings.TrimSpace(q.Get("source")),
		Limit:      per,
		Offset:     (page - 1) * per,
	}
	if actorID := parseInt64Query(r, "actor_id"); actorID != 0 {
		f.ActorID = actorID
	}
	if raw := strings.TrimSpace(q.Get("status_code")); raw != "" {
		if code, err := strconv.Atoi(raw); err == nil && code >= 100 && code <= 599 {
			f.StatusCode = &code
		}
	}
	if from := s.dateQuery(r, "from"); from != nil {
		f.From = from
	}
	if to := s.dateQuery(r, "to"); to != nil {
		end := *to + 86399
		f.To = &end
	}

	logs, total, err := s.deps.Store.AuditLogs().List(ctx, f)
	if err != nil {
		s.deps.Log.Error("list audit logs", slog.Any("error", err))
	}
	users, _, err := s.deps.Store.Users().List(ctx, store.UserFilter{Limit: 500})
	if err != nil {
		s.deps.Log.Error("list audit actors", slog.Any("error", err))
	}

	s.render(w, r, "jms_admin_audit.html", map[string]any{
		"Title":      "审计",
		"AuditLogs":  logs,
		"Total":      total,
		"Filter":     f,
		"Users":      users,
		"Query":      q,
		"Per":        per,
		"PerSet":     strings.TrimSpace(q.Get("per")) != "",
		"ExportURL":  auditExportURL(q),
		"Pagination": newPagination(r, total, page, per),
		// Blob body references from detail_json, keyed by audit row id.
		"AuditBlobRefs": auditBlobRefMap(logs),
	})
	s.setAdminViewAudit(w, r, audit.TypeAdminAuditView, "audit", "list", "audit")
}

// parseAuditPer reads the audit page size. A missing value keeps the small
// default; numeric values are clamped to 8–100 and malformed values fall back
// to the default instead of failing the page.
func parseAuditPer(r *http.Request) int {
	raw := strings.TrimSpace(r.URL.Query().Get("per"))
	if raw == "" {
		return adminAuditPerDefault
	}
	per, err := strconv.Atoi(raw)
	if err != nil {
		return adminAuditPerDefault
	}
	if per < adminAuditPerMin {
		return adminAuditPerMin
	}
	if per > adminAuditPerMax {
		return adminAuditPerMax
	}
	return per
}

// auditExportOutcome is the auditable summary of one CSV export.
type auditExportOutcome struct {
	filters   map[string]any
	rows      int
	bytes     int64
	truncated bool
	result    string
	reason    string
	duration  time.Duration
}

// handleAdminAuditExport streams the current /admin/audit filter as CSV
// the audit row all complete before the response becomes a download; data rows
// are fetched in batches so memory stays bounded.
func (s *Server) handleAdminAuditExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	actor := s.sessionUser(r)
	if actor == nil {
		s.renderError(w, r, http.StatusForbidden, "Forbidden")
		return
	}

	started := time.Now()
	perMinute := s.auditExportPerMinute
	if perMinute <= 0 {
		perMinute = auditExportPerMinute
	}
	key := "audit-export:" + strconv.FormatInt(actor.ID, 10)
	allowed, retryAfter := s.limiter.Allow(key, perMinute, time.Minute)
	if !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
		s.renderError(w, r, http.StatusTooManyRequests, "Too Many Requests")
		// §3.3: a rate-limited request is logged but never audited.
		return
	}

	filter, filters, err := s.auditExportFilter(r)
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Bad Request")
		s.finishAuditExport(w, r, actor, auditExportOutcome{
			filters:  filters,
			result:   audit.ResultFailed,
			reason:   "invalid_filter",
			duration: time.Since(started),
		})
		return
	}

	loc := s.auditExportLocation()
	ctx := r.Context()
	total, err := s.deps.Store.AuditLogs().Count(ctx, filter)
	if err != nil {
		s.deps.Log.Error("audit export count", slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		s.finishAuditExport(w, r, actor, auditExportOutcome{
			filters:  filters,
			result:   audit.ResultFailed,
			reason:   "query_failed",
			duration: time.Since(started),
		})
		return
	}

	maxRows := s.auditExportMaxRows
	if maxRows <= 0 {
		maxRows = auditExportMaxRows
	}
	maxBytes := s.auditExportMaxBytes
	if maxBytes <= 0 {
		maxBytes = auditExportMaxBytes
	}
	batchRows := s.auditExportBatchRows
	if batchRows <= 0 {
		batchRows = auditExportBatchRows
	}

	target := total
	rowTruncated := false
	if target > maxRows {
		target = maxRows
		rowTruncated = true
	}

	headerBytes, err := encodeAuditExportRecord(auditExportHeader())
	if err != nil {
		s.deps.Log.Error("audit export header", slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		s.finishAuditExport(w, r, actor, auditExportOutcome{
			filters:  filters,
			result:   audit.ResultFailed,
			reason:   "query_failed",
			duration: time.Since(started),
		})
		return
	}

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition",
		"attachment; filename=audit-"+started.In(loc).Format("20060102-150405")+".csv")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Trailer", "X-Export-Truncated")
	w.WriteHeader(http.StatusOK)

	var written int64
	var writeErr error
	outOfBytes := false
	write := func(p []byte) bool {
		if written+int64(len(p)) > maxBytes {
			outOfBytes = true
			return false
		}
		n, err := w.Write(p)
		written += int64(n)
		if err != nil {
			writeErr = err
			return false
		}
		return true
	}

	// UTF-8 BOM keeps Excel from misreading Chinese column values.
	if !write([]byte{0xEF, 0xBB, 0xBF}) || !write(headerBytes) {
		if writeErr == nil && !outOfBytes {
			writeErr = errors.New("audit export: header write stopped")
		}
	}

	rowsWritten := 0
	offset := 0
	stopped := writeErr != nil || outOfBytes
	clientClosed := false
	queryErr := false
	for !stopped && rowsWritten < target {
		if ctx.Err() != nil {
			clientClosed = true
			break
		}
		filter.Limit = batchRows
		filter.Offset = offset
		logs, _, listErr := s.deps.Store.AuditLogs().List(ctx, filter)
		if listErr != nil {
			s.deps.Log.Error("audit export list", slog.Any("error", listErr))
			queryErr = true
			break
		}
		if len(logs) == 0 {
			break
		}
		for i := range logs {
			if rowsWritten >= target {
				break
			}
			payload, err := encodeAuditExportRecord(auditExportRecord(&logs[i], loc))
			if err != nil {
				writeErr = err
				stopped = true
				break
			}
			if !write(payload) {
				stopped = true
				break
			}
			rowsWritten++
		}
		offset += len(logs)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		if stopped || clientClosed || queryErr {
			break
		}
		if len(logs) < batchRows {
			break
		}
	}

	truncated := rowTruncated || stopped || clientClosed || queryErr
	result := audit.ResultOK
	reason := ""
	switch {
	case writeErr != nil:
		result, reason = audit.ResultFailed, "write_error"
	case outOfBytes:
		result, reason = audit.ResultFailed, "size_limit"
	case clientClosed:
		result, reason = audit.ResultFailed, "client_closed"
	case queryErr:
		result, reason = audit.ResultFailed, "query_failed"
	case rowTruncated:
		result, reason = audit.ResultFailed, "row_limit"
	}
	if truncated {
		w.Header().Set("X-Export-Truncated", "1")
	}

	s.finishAuditExport(w, r, actor, auditExportOutcome{
		filters:   filters,
		rows:      rowsWritten,
		bytes:     written,
		truncated: truncated,
		result:    result,
		reason:    reason,
		duration:  time.Since(started),
	})
}

// finishAuditExport writes the single admin.audit.export row with a detached
// context so a canceled request cannot drop the audit record.
func (s *Server) finishAuditExport(w http.ResponseWriter, r *http.Request, actor *store.User, outcome auditExportOutcome) {
	entry := audit.EntryFromContext(r.Context())
	if entry == nil {
		return
	}
	entry.SetType(audit.TypeAdminAuditExport).
		SetActor(&actor.ID, actor.Role, actor.Name, actor.Email).
		SetTarget("audit", "list", "").
		SetResult(outcome.result).
		SetReason(outcome.reason)
	entry.SetBusiness("format", "csv")
	entry.SetBusiness("filters", outcome.filters)
	entry.SetBusiness("row_count", outcome.rows)
	entry.SetBusiness("bytes", outcome.bytes)
	entry.SetBusiness("truncated", outcome.truncated)
	entry.SetBusiness("duration_ms", outcome.duration.Milliseconds())

	status := http.StatusOK
	var responseBytes int64
	if recorder, ok := w.(*responseWriter); ok {
		status = recorder.status
		responseBytes = recorder.bytes
	}
	entry.StatusCode = status
	entry.ResponseBytes = responseBytes
	entry.ResponseContentType = w.Header().Get("Content-Type")
	entry.DurationMs = outcome.duration.Milliseconds()

	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	s.writeAuditEntry(r.WithContext(ctx), entry)
}

// auditExportFilter validates the /admin/audit query the same way the page
// reads it, but rejects malformed values before the stream starts. With no
// date bounds it defaults to the last seven days (§3.1).
func (s *Server) auditExportFilter(r *http.Request) (store.AuditLogFilter, map[string]any, error) {
	q := r.URL.Query()
	raw := func(key string) string { return strings.TrimSpace(q.Get(key)) }

	auditType := raw("type")
	if auditType == "" {
		auditType = raw("audit_type")
	}
	switch auditType {
	case "download", "auth", "admin.user", "admin.link", "upstream", "system", "security":
		auditType += "."
	}
	if len(auditType) > 128 {
		return store.AuditLogFilter{}, nil, errors.New("audit type too long")
	}

	f := store.AuditLogFilter{
		AuditType:  auditType,
		Result:     raw("result"),
		Reason:     raw("reason"),
		TargetType: raw("target_type"),
		TargetID:   raw("target_id"),
		RequestID:  raw("request_id"),
		IP:         raw("ip"),
		Source:     raw("source"),
	}
	switch f.Result {
	case "", "ok", "denied", "failed", "skipped":
	default:
		return store.AuditLogFilter{}, nil, errors.New("invalid result")
	}
	switch f.Source {
	case "", "web", "cli", "job", "system":
	default:
		return store.AuditLogFilter{}, nil, errors.New("invalid source")
	}
	for _, value := range []string{f.Reason, f.TargetType, f.TargetID, f.RequestID} {
		if len(value) > 256 {
			return store.AuditLogFilter{}, nil, errors.New("filter value too long")
		}
	}
	if len(f.IP) > 64 {
		return store.AuditLogFilter{}, nil, errors.New("ip too long")
	}
	if rawActor := raw("actor_id"); rawActor != "" {
		actorID, err := strconv.ParseInt(rawActor, 10, 64)
		if err != nil || actorID <= 0 {
			return store.AuditLogFilter{}, nil, errors.New("invalid actor_id")
		}
		f.ActorID = actorID
	}
	if rawCode := raw("status_code"); rawCode != "" {
		code, err := strconv.Atoi(rawCode)
		if err != nil || code < 100 || code > 599 {
			return store.AuditLogFilter{}, nil, errors.New("invalid status_code")
		}
		f.StatusCode = &code
	}

	loc := s.auditExportLocation()
	if rawFrom := raw("from"); rawFrom != "" {
		ts, err := parseAuditExportDate(rawFrom, loc)
		if err != nil {
			return store.AuditLogFilter{}, nil, errors.New("invalid from")
		}
		f.From = &ts
	}
	if rawTo := raw("to"); rawTo != "" {
		ts, err := parseAuditExportDate(rawTo, loc)
		if err != nil {
			return store.AuditLogFilter{}, nil, errors.New("invalid to")
		}
		end := ts + 86399
		f.To = &end
	}
	if f.From == nil && f.To == nil {
		now := time.Now().Unix()
		from := now - 7*86400
		f.From = &from
		f.To = &now
	}
	if f.From != nil && f.To != nil && *f.From > *f.To {
		return store.AuditLogFilter{}, nil, errors.New("from is after to")
	}

	return f, auditExportFilterDetail(f, loc), nil
}

func (s *Server) auditExportLocation() *time.Location {
	loc, err := s.deps.Config.Location()
	if err != nil || loc == nil {
		return time.Local
	}
	return loc
}

func parseAuditExportDate(raw string, loc *time.Location) (int64, error) {
	parsed, err := time.ParseInLocation("2006-01-02", raw, loc)
	if err != nil {
		return 0, err
	}
	return parsed.Unix(), nil
}

// auditExportFilterDetail is the normalized filter object stored in the audit
// row's detail_json.business.filters.
func auditExportFilterDetail(f store.AuditLogFilter, loc *time.Location) map[string]any {
	out := map[string]any{}
	if f.AuditType != "" {
		out["type"] = f.AuditType
	}
	if f.Result != "" {
		out["result"] = f.Result
	}
	if f.Reason != "" {
		out["reason"] = f.Reason
	}
	if f.ActorID != 0 {
		out["actor_id"] = f.ActorID
	}
	if f.TargetType != "" {
		out["target_type"] = f.TargetType
	}
	if f.TargetID != "" {
		out["target_id"] = f.TargetID
	}
	if f.RequestID != "" {
		out["request_id"] = f.RequestID
	}
	if f.StatusCode != nil {
		out["status_code"] = *f.StatusCode
	}
	if f.IP != "" {
		out["ip"] = f.IP
	}
	if f.Source != "" {
		out["source"] = f.Source
	}
	if f.From != nil {
		out["from"] = time.Unix(*f.From, 0).In(loc).Format(time.RFC3339)
	}
	if f.To != nil {
		out["to"] = time.Unix(*f.To, 0).In(loc).Format(time.RFC3339)
	}
	return out
}

// auditExportURL builds the download link for the current filters. Pagination
// has no meaning for an export, so it is dropped.
func auditExportURL(q url.Values) string {
	query := auditExportQuery(q)
	if query == "" {
		return "/admin/audit/export"
	}
	return "/admin/audit/export?" + query
}

// auditExportQuery keeps the current page filters for the download link and
// drops pagination, which has no meaning for an export. The dynamic per-page
// hint is pagination state too and must not leak into the export.
func auditExportQuery(q url.Values) string {
	values := make(url.Values, len(q))
	for key, list := range q {
		if key == "page" || key == "per" {
			continue
		}
		for _, value := range list {
			if strings.TrimSpace(value) == "" {
				continue
			}
			values.Add(key, value)
		}
	}
	return values.Encode()
}

func encodeAuditExportRecord(record []string) ([]byte, error) {
	var buf bytes.Buffer
	writer := csv.NewWriter(&buf)
	if err := writer.Write(record); err != nil {
		return nil, err
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func auditExportRecord(l *store.AuditLog, loc *time.Location) []string {
	actorID := ""
	if l.ActorID != nil {
		actorID = strconv.FormatInt(*l.ActorID, 10)
	}
	record := []string{
		strconv.FormatInt(l.ID, 10),
		time.Unix(l.CreatedAt, 0).In(loc).Format(time.RFC3339),
		l.AuditType,
		actorID,
		l.ActorRole,
		l.ActorEmail,
		l.IP,
		l.Method,
		l.Path,
		strconv.Itoa(l.StatusCode),
		l.Result,
		l.Reason,
		l.TargetType,
		l.TargetID,
		l.RequestID,
		l.Source,
		l.DetailJSON,
	}
	for i := range record {
		// id and status_code are numeric columns; formula escaping would turn
		// them into text.
		if i == 0 || i == 9 {
			continue
		}
		record[i] = auditExportCell(record[i])
	}
	return record
}

// auditExportCell prefixes spreadsheet formula starters so Excel/LibreOffice
func auditExportCell(value string) string {
	if value == "" {
		return value
	}
	switch value[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + value
	}
	return value
}

// handleAdminSettings renders the editable job schedules and notification
func (s *Server) handleAdminSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	data := s.adminSettingsData(r.Context(), r.URL.Query().Get("message"), "", nil, r.URL.Query().Get("geo_job"), r.URL.Query())
	s.render(w, r, "jms_admin_settings.html", data)
	s.setAdminViewAudit(w, r, audit.TypeAdminSettingsView, "system", "settings", "settings")
}

// handleAdminPassword changes the signed-in administrator's password. Errors
// render the admin settings page, never the user settings page.
func (s *Server) handleAdminPassword(w http.ResponseWriter, r *http.Request) {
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
	s.changePassword(w, r, user, func(message string) {
		data := s.adminSettingsData(r.Context(), "", "", nil, "")
		data["Error"] = message
		s.render(w, r, "jms_admin_settings.html", data)
	}, "/admin/settings?message=密码已修改")
}

// renderAdminSettings renders the settings page with an optional inline
// schedule error. status is 200 for a plain GET, 409/422 for a schedule
// rejection that must preserve the submitted cron.
func (s *Server) renderAdminSettings(w http.ResponseWriter, r *http.Request, status int, scheduleError string, form *adminScheduleFormState) {
	s.renderStatus(w, r, "jms_admin_settings.html", status, s.adminSettingsData(r.Context(), r.URL.Query().Get("message"), scheduleError, form, "", r.URL.Query()))
}

func (s *Server) adminSettingsData(ctx context.Context, message, scheduleError string, form *adminScheduleFormState, geoFilter string, query ...url.Values) map[string]any {
	loc, err := s.deps.Config.Location()
	if err != nil || loc == nil {
		loc = time.Local
	}

	infos := s.deps.Jobs.ScheduleInfo()
	schedules := make([]adminJobScheduleView, 0, len(infos))
	for _, info := range infos {
		def, _ := s.deps.Jobs.Def(info.Name)
		view := adminJobScheduleView{
			Name:        info.Name,
			Slug:        def.Slug,
			Filename:    def.Filename,
			Cron:        info.Cron,
			ConfigCron:  info.ConfigCron,
			StoredCron:  info.StoredCron,
			Timezone:    info.Timezone,
			Source:      info.Source,
			SourceLabel: adminScheduleSourceLabel(info),
			Revision:    info.Revision,
			Paused:      info.Source == job.ScheduleSourceDB && !info.Enabled,
			ManualOnly:  info.Source == job.ScheduleSourceConfig && info.ConfigCron == "",
			ConfigInvalid: info.Source == job.ScheduleSourceConfig &&
				info.ConfigCron != "" && !info.Enabled,
		}
		if !info.NextRun.IsZero() {
			view.NextRun = info.NextRun.In(loc).Format("2006-01-02 15:04")
		}
		if !info.LastRun.IsZero() {
			view.LastRun = info.LastRun.In(loc).Format("2006-01-02 15:04")
			view.LastResult = info.LastResult
		}

		// The form edits the database override when one exists (including a
		// paused row) and otherwise starts from the config default.
		view.FormCron = view.StoredCron
		if view.FormCron == "" {
			view.FormCron = view.ConfigCron
		}
		view.FormEnabled = true
		if info.Source == job.ScheduleSourceDB {
			view.FormEnabled = info.Enabled
		}
		if form != nil && form.JobName == info.Name {
			view.FormCron = form.Cron
			view.FormEnabled = form.Enabled
			if form.Timezone != "" {
				view.Timezone = form.Timezone
			}
		}
		schedules = append(schedules, view)
	}

	configured := make(map[string]struct{}, len(infos))
	for _, info := range infos {
		configured[info.Name] = struct{}{}
	}
	orphans := make([]adminOrphanScheduleView, 0)
	rows, err := s.deps.Store.Schedules().List(ctx)
	if err != nil {
		s.deps.Log.Error("list job schedules", slog.Any("error", err))
	} else {
		for _, row := range rows {
			name := strings.TrimSpace(row.JobName)
			if _, ok := configured[name]; ok {
				continue
			}
			orphans = append(orphans, adminOrphanScheduleView{
				Name:     name,
				Cron:     row.Cron,
				Timezone: row.Timezone,
				Revision: row.Revision,
				Enabled:  row.Enabled,
			})
		}
	}

	timezone := loc.String()
	if len(infos) > 0 && infos[0].Timezone != "" {
		timezone = infos[0].Timezone
	}

	failedEmails, err := s.deps.Store.Emails().CountFailed(ctx)
	if err != nil {
		s.deps.Log.Error("count failed emails", slog.Any("error", err))
	}
	failedList, failedTotal := s.adminFailedEmailViewData(ctx)
	if failedTotal == 0 {
		failedTotal = int64(failedEmails)
	}
	q := url.Values{}
	if len(query) > 0 && query[0] != nil {
		q = query[0]
	}

	return map[string]any{
		"Title":              "设置",
		"Message":            message,
		"JobSchedules":       schedules,
		"OrphanSchedules":    orphans,
		"ScheduleError":      scheduleError,
		"ScheduleTimezone":   timezone,
		"SMTPConfigured":     s.deps.Config.SMTPConfigured(),
		"FailedEmails":       failedEmails,
		"FailedEmailList":    failedList,
		"FailedEmailTotal":   failedTotal,
		"EmailReturnTo":      "/admin/settings",
		"NotifyTaskFailure":  true,
		"NotifyConfigUpdate": s.deps.Config.Mail.AdminNotifyUpdates,
		// There is no separate admin digest switch; it follows the configured
		// expiry reminder window.
		"NotifyExpiryDigest": s.deps.Config.Mail.ExpiryReminderDays > 0,
		// Geo status prefers external file metadata; without one it reports the
		"GeoIPStatus":       s.geoDatabaseStatus(loc),
		"NodeNamingEnabled": s.deps.Config.Geo.Naming.Enabled,
		"GeoPreviewURL":     "/admin/settings/geo/preview",
		"GeoAdmin":          s.adminGeoPageData(ctx, geoFilter),
		"Storage":           s.adminStorageView(ctx),
		"Metrics":           s.adminMetricsView(),
		"Quota":             s.adminQuotaView(),
		"EmailBounce":       s.adminEmailBounceViewData(ctx, q),
	}
}

// adminScheduleSourceLabel describes where the effective plan comes from.
func adminScheduleSourceLabel(info job.ScheduleInfo) string {
	switch {
	case info.Source == job.ScheduleSourceDB && !info.Enabled:
		return "已暂停"
	case info.Source == job.ScheduleSourceDB:
		return "数据库"
	case info.ConfigCron == "":
		return "仅手动"
	case !info.Enabled:
		return "配置无效"
	default:
		return "配置默认"
	}
}

// handleAdminSchedule saves, pauses, resumes or resets one job schedule
// and a CSRF token; the route is wrapped by requireAdmin in server.go.
func (s *Server) handleAdminSchedule(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	actor := s.sessionUser(r)
	action := strings.TrimSpace(r.PostFormValue("action"))
	jobName := strings.TrimSpace(r.PostFormValue("job_name"))

	if !s.csrfValid(r) {
		s.setScheduleAudit(r, actor, action, jobName, audit.ResultDenied, "csrf", nil)
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid form")
		return
	}
	if jobName == "" || !validScheduleAction(action) {
		s.setScheduleAudit(r, actor, action, jobName, audit.ResultDenied, "invalid_request", nil)
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}

	revision, revisionOK := parseScheduleRevision(r.PostFormValue("revision"))
	if !revisionOK {
		s.setScheduleAudit(r, actor, action, jobName, audit.ResultDenied, "invalid_revision",
			map[string]any{"revision": strings.TrimSpace(r.PostFormValue("revision"))})
		s.renderError(w, r, http.StatusBadRequest, "revision 无效")
		return
	}

	// ScheduleInfo also loads the database overrides once for this process, so
	// a reset issued before the first page view still sees the in-memory row.
	infos := s.deps.Jobs.ScheduleInfo()
	var info *job.ScheduleInfo
	for i := range infos {
		if infos[i].Name == jobName {
			info = &infos[i]
			break
		}
	}
	if action != "reset" && info == nil {
		s.setScheduleAudit(r, actor, action, jobName, audit.ResultDenied, "unknown_job", nil)
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}

	current, err := s.currentJobSchedule(r.Context(), jobName)
	if err != nil {
		s.deps.Log.Error("get job schedule", slog.String("job", jobName), slog.Any("error", err))
		s.setScheduleAudit(r, actor, action, jobName, audit.ResultFailed, "db_error", nil)
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}

	switch action {
	case "save":
		s.handleAdminScheduleSave(w, r, actor, jobName, revision, info, current)
	case "pause":
		s.handleAdminSchedulePause(w, r, actor, jobName, revision, info, current)
	case "resume":
		s.handleAdminScheduleResume(w, r, actor, jobName, revision, info, current)
	case "reset":
		s.handleAdminScheduleReset(w, r, actor, jobName, info, current)
	}
}

func (s *Server) handleAdminScheduleSave(w http.ResponseWriter, r *http.Request, actor *store.User,
	jobName string, revision int64, info *job.ScheduleInfo, current *store.JobSchedule) {
	ctx := r.Context()
	rawCron := r.PostFormValue("cron")
	cron := job.NormalizeCron(rawCron)
	enabled := parseScheduleEnabled(r.PostFormValue("enabled"))
	timezone := s.scheduleTimezone(info)
	form := &adminScheduleFormState{
		JobName: jobName, Cron: strings.TrimSpace(rawCron), Timezone: timezone, Enabled: enabled,
	}

	if err := job.ValidateCron(rawCron); err != nil {
		s.setScheduleAudit(r, actor, "save", jobName, audit.ResultDenied, "invalid_cron", map[string]any{
			"cron":     strings.TrimSpace(rawCron),
			"timezone": timezone,
			"enabled":  boolInt(enabled),
			"revision": revision,
			"error":    err.Error(),
		})
		s.renderAdminSettings(w, r, http.StatusUnprocessableEntity,
			"Cron 表达式无效："+err.Error(), form)
		return
	}
	if current != nil && revision != current.Revision {
		s.renderScheduleConflict(w, r, actor, "save", jobName, revision, current)
		return
	}
	if current != nil &&
		job.NormalizeCron(current.Cron) == cron &&
		scheduleTimezoneOf(current, timezone) == timezone &&
		current.Enabled == enabled {
		http.Redirect(w, r, "/admin/settings#schedule", http.StatusSeeOther)
		return
	}

	previous := s.schedulePrevious(info, current)
	row := &store.JobSchedule{
		JobName:   jobName,
		Cron:      cron,
		Timezone:  timezone,
		Enabled:   enabled,
		UpdatedBy: scheduleActorID(actor),
	}
	if err := s.deps.Store.Schedules().Upsert(ctx, row); err != nil {
		s.deps.Log.Error("save job schedule", slog.String("job", jobName), slog.Any("error", err))
		s.setScheduleAudit(r, actor, "save", jobName, audit.ResultFailed, "db_error",
			scheduleBusiness(row, previous))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	if err := s.deps.Jobs.ApplySchedule(*row); err != nil {
		s.setScheduleAudit(r, actor, "save", jobName, audit.ResultFailed, "apply_failed",
			scheduleBusiness(row, previous))
		s.writeScheduleApplyFailedAudit(r, actor, "save", jobName, row.Revision, err)
		s.renderError(w, r, http.StatusInternalServerError,
			"计划已保存，但进程内调度器更新失败；重启后生效。")
		return
	}

	s.setScheduleAudit(r, actor, "save", jobName, audit.ResultOK, "", scheduleBusiness(row, previous))
	http.Redirect(w, r, "/admin/settings#schedule", http.StatusSeeOther)
}

func (s *Server) handleAdminSchedulePause(w http.ResponseWriter, r *http.Request, actor *store.User,
	jobName string, revision int64, info *job.ScheduleInfo, current *store.JobSchedule) {
	if current != nil && revision != current.Revision {
		s.renderScheduleConflict(w, r, actor, "pause", jobName, revision, current)
		return
	}
	if current != nil && !current.Enabled {
		http.Redirect(w, r, "/admin/settings#schedule", http.StatusSeeOther)
		return
	}

	form := &adminScheduleFormState{
		JobName: jobName, Cron: info.ConfigCron, Timezone: s.scheduleTimezone(info), Enabled: false,
	}
	var cron string
	if current == nil {
		if strings.TrimSpace(info.ConfigCron) == "" {
			s.setScheduleAudit(r, actor, "pause", jobName, audit.ResultDenied, "config_cron_empty", nil)
			s.renderAdminSettings(w, r, http.StatusUnprocessableEntity,
				"配置 cron 为空，此任务本来就只手动运行，无需暂停。", form)
			return
		}
		if err := job.ValidateCron(info.ConfigCron); err != nil {
			s.setScheduleAudit(r, actor, "pause", jobName, audit.ResultDenied, "invalid_cron",
				map[string]any{"cron": info.ConfigCron, "error": err.Error()})
			s.renderAdminSettings(w, r, http.StatusUnprocessableEntity,
				"配置中的 cron 无效："+err.Error(), form)
			return
		}
		cron = job.NormalizeCron(info.ConfigCron)
	} else {
		if err := job.ValidateCron(current.Cron); err != nil {
			s.setScheduleAudit(r, actor, "pause", jobName, audit.ResultDenied, "invalid_cron",
				map[string]any{"cron": current.Cron, "error": err.Error()})
			s.renderAdminSettings(w, r, http.StatusUnprocessableEntity,
				"当前计划中的 cron 无效："+err.Error(), form)
			return
		}
		cron = job.NormalizeCron(current.Cron)
	}

	previous := s.schedulePrevious(info, current)
	row := &store.JobSchedule{
		JobName:   jobName,
		Cron:      cron,
		Timezone:  s.scheduleTimezone(info),
		Enabled:   false,
		UpdatedBy: scheduleActorID(actor),
	}
	if err := s.deps.Store.Schedules().Upsert(r.Context(), row); err != nil {
		s.deps.Log.Error("pause job schedule", slog.String("job", jobName), slog.Any("error", err))
		s.setScheduleAudit(r, actor, "pause", jobName, audit.ResultFailed, "db_error",
			scheduleBusiness(row, previous))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	if err := s.deps.Jobs.ApplySchedule(*row); err != nil {
		s.setScheduleAudit(r, actor, "pause", jobName, audit.ResultFailed, "apply_failed",
			scheduleBusiness(row, previous))
		s.writeScheduleApplyFailedAudit(r, actor, "pause", jobName, row.Revision, err)
		s.renderError(w, r, http.StatusInternalServerError,
			"暂停已保存，但进程内调度器更新失败；重启后生效。")
		return
	}

	s.setScheduleAudit(r, actor, "pause", jobName, audit.ResultOK, "", scheduleBusiness(row, previous))
	http.Redirect(w, r, "/admin/settings#schedule", http.StatusSeeOther)
}

func (s *Server) handleAdminScheduleResume(w http.ResponseWriter, r *http.Request, actor *store.User,
	jobName string, revision int64, info *job.ScheduleInfo, current *store.JobSchedule) {
	if current == nil {
		s.setScheduleAudit(r, actor, "resume", jobName, audit.ResultDenied, "no_override", nil)
		s.renderAdminSettings(w, r, http.StatusUnprocessableEntity,
			"当前没有数据库计划可恢复；请先保存一个计划。", &adminScheduleFormState{
				JobName: jobName, Cron: info.ConfigCron, Timezone: s.scheduleTimezone(info), Enabled: true,
			})
		return
	}
	if revision != current.Revision {
		s.renderScheduleConflict(w, r, actor, "resume", jobName, revision, current)
		return
	}
	if current.Enabled {
		http.Redirect(w, r, "/admin/settings#schedule", http.StatusSeeOther)
		return
	}
	if err := job.ValidateCron(current.Cron); err != nil {
		s.setScheduleAudit(r, actor, "resume", jobName, audit.ResultDenied, "invalid_cron",
			map[string]any{"cron": current.Cron, "error": err.Error()})
		s.renderAdminSettings(w, r, http.StatusUnprocessableEntity,
			"当前计划中的 cron 无效："+err.Error(), &adminScheduleFormState{
				JobName: jobName, Cron: current.Cron, Timezone: s.scheduleTimezone(info), Enabled: true,
			})
		return
	}

	previous := s.schedulePrevious(info, current)
	row := &store.JobSchedule{
		JobName:   jobName,
		Cron:      job.NormalizeCron(current.Cron),
		Timezone:  s.scheduleTimezone(info),
		Enabled:   true,
		UpdatedBy: scheduleActorID(actor),
	}
	if err := s.deps.Store.Schedules().Upsert(r.Context(), row); err != nil {
		s.deps.Log.Error("resume job schedule", slog.String("job", jobName), slog.Any("error", err))
		s.setScheduleAudit(r, actor, "resume", jobName, audit.ResultFailed, "db_error",
			scheduleBusiness(row, previous))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	if err := s.deps.Jobs.ApplySchedule(*row); err != nil {
		s.setScheduleAudit(r, actor, "resume", jobName, audit.ResultFailed, "apply_failed",
			scheduleBusiness(row, previous))
		s.writeScheduleApplyFailedAudit(r, actor, "resume", jobName, row.Revision, err)
		s.renderError(w, r, http.StatusInternalServerError,
			"恢复已保存，但进程内调度器更新失败；重启后生效。")
		return
	}

	s.setScheduleAudit(r, actor, "resume", jobName, audit.ResultOK, "", scheduleBusiness(row, previous))
	http.Redirect(w, r, "/admin/settings#schedule", http.StatusSeeOther)
}

func (s *Server) handleAdminScheduleReset(w http.ResponseWriter, r *http.Request, actor *store.User,
	jobName string, info *job.ScheduleInfo, current *store.JobSchedule) {
	if current == nil {
		// Resetting an unknown job without a row is a no-op, not an error
		http.Redirect(w, r, "/admin/settings#schedule", http.StatusSeeOther)
		return
	}

	previous := s.schedulePrevious(info, current)
	if err := s.deps.Store.Schedules().Delete(r.Context(), jobName); err != nil {
		s.deps.Log.Error("delete job schedule", slog.String("job", jobName), slog.Any("error", err))
		s.setScheduleAudit(r, actor, "reset", jobName, audit.ResultFailed, "db_error",
			map[string]any{"previous": previous})
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	if err := s.deps.Jobs.ResetSchedule(jobName); err != nil {
		s.setScheduleAudit(r, actor, "reset", jobName, audit.ResultFailed, "apply_failed",
			map[string]any{"previous": previous})
		s.writeScheduleApplyFailedAudit(r, actor, "reset", jobName, current.Revision, err)
		s.renderError(w, r, http.StatusInternalServerError,
			"覆盖行已删除，但进程内调度器更新失败；重启后生效。")
		return
	}

	configCron := ""
	configEnabled := false
	if info != nil {
		configCron = info.ConfigCron
		configEnabled = configCron != "" && job.ValidateCron(configCron) == nil
	}
	timezone := s.scheduleTimezone(info)
	if info == nil && strings.TrimSpace(current.Timezone) != "" {
		timezone = strings.TrimSpace(current.Timezone)
	}
	business := map[string]any{
		"job":      jobName,
		"cron":     configCron,
		"timezone": timezone,
		"enabled":  boolInt(configEnabled),
		"revision": 0,
		"previous": previous,
		"next": map[string]any{
			"cron":     configCron,
			"timezone": timezone,
			"enabled":  boolInt(configEnabled),
			"source":   job.ScheduleSourceConfig,
			"revision": 0,
		},
	}
	s.setScheduleAudit(r, actor, "reset", jobName, audit.ResultOK, "", business)
	http.Redirect(w, r, "/admin/settings#schedule", http.StatusSeeOther)
}

// renderScheduleConflict returns the 409 page for a stale revision.
func (s *Server) renderScheduleConflict(w http.ResponseWriter, r *http.Request, actor *store.User,
	action, jobName string, revision int64, current *store.JobSchedule) {
	s.setScheduleAudit(r, actor, action, jobName, audit.ResultDenied, "revision_conflict",
		map[string]any{"revision": revision, "current_revision": current.Revision})
	s.renderAdminSettings(w, r, http.StatusConflict, fmt.Sprintf(
		"计划已被其他管理员修改（当前版本 %d，提交版本 %d），请刷新后重试。",
		current.Revision, revision), nil)
}

// scheduleBusiness builds the audit detail for one schedule change. The flat
// cron/timezone/enabled/revision keys match the task contract; previous and
func scheduleBusiness(row *store.JobSchedule, previous map[string]any) map[string]any {
	next := map[string]any{
		"cron":     row.Cron,
		"timezone": row.Timezone,
		"enabled":  boolInt(row.Enabled),
		"source":   job.ScheduleSourceDB,
		"revision": row.Revision,
	}
	return map[string]any{
		"job":      row.JobName,
		"cron":     row.Cron,
		"timezone": row.Timezone,
		"enabled":  boolInt(row.Enabled),
		"revision": row.Revision,
		"previous": previous,
		"next":     next,
	}
}

// schedulePrevious snapshots the plan before the change for the audit row.
func (s *Server) schedulePrevious(info *job.ScheduleInfo, current *store.JobSchedule) map[string]any {
	previous := map[string]any{
		"cron":     "",
		"timezone": s.scheduleTimezone(info),
		"enabled":  0,
		"source":   job.ScheduleSourceConfig,
		"revision": 0,
	}
	if info != nil {
		previous["cron"] = info.ConfigCron
		previous["timezone"] = info.Timezone
		previous["revision"] = info.Revision
		if info.ConfigCron != "" && job.ValidateCron(info.ConfigCron) == nil {
			previous["enabled"] = 1
		}
	}
	if current != nil {
		previous["cron"] = current.Cron
		previous["timezone"] = scheduleTimezoneOf(current, s.scheduleTimezone(info))
		previous["enabled"] = boolInt(current.Enabled)
		previous["source"] = job.ScheduleSourceDB
		previous["revision"] = current.Revision
	}
	return previous
}

// currentJobSchedule returns nil when no override row exists.
func (s *Server) currentJobSchedule(ctx context.Context, jobName string) (*store.JobSchedule, error) {
	row, err := s.deps.Store.Schedules().Get(ctx, jobName)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	return row, err
}

// scheduleTimezone is the server-wide timezone; per-job timezones are not
func (s *Server) scheduleTimezone(info *job.ScheduleInfo) string {
	if info != nil && strings.TrimSpace(info.Timezone) != "" {
		return strings.TrimSpace(info.Timezone)
	}
	loc, err := s.deps.Config.Location()
	if err != nil || loc == nil {
		return "Local"
	}
	return loc.String()
}

func scheduleTimezoneOf(row *store.JobSchedule, fallback string) string {
	if row != nil && strings.TrimSpace(row.Timezone) != "" {
		return strings.TrimSpace(row.Timezone)
	}
	return fallback
}

func scheduleActorID(actor *store.User) *int64 {
	if actor == nil {
		return nil
	}
	id := actor.ID
	return &id
}

func validScheduleAction(action string) bool {
	switch action {
	case "save", "pause", "resume", "reset":
		return true
	default:
		return false
	}
}

func scheduleAuditType(action string) string {
	switch action {
	case "pause":
		return audit.TypeAdminSchedulePause
	case "resume":
		return audit.TypeAdminScheduleResume
	case "reset":
		return audit.TypeAdminScheduleReset
	default:
		return audit.TypeAdminScheduleSave
	}
}

// setScheduleAudit fills the request-scoped audit entry. The middleware writes
// the row after the response, matching the other admin actions in v0.6.
func (s *Server) setScheduleAudit(r *http.Request, actor *store.User, action, jobName, result, reason string, business map[string]any) {
	entry := audit.EntryFromContext(r.Context())
	if entry == nil {
		return
	}
	setAuditActor(entry, actor)
	entry.SetType(scheduleAuditType(action)).
		SetTarget("job", jobName, jobName).
		SetResult(result)
	if reason != "" {
		entry.SetReason(reason)
	}
	if action != "" {
		entry.SetBusiness("action", action)
	}
	for key, value := range business {
		entry.SetBusiness(key, value)
	}
}

// writeScheduleApplyFailedAudit writes the separate post-commit failure row
// restart applies the stored plan.
func (s *Server) writeScheduleApplyFailedAudit(r *http.Request, actor *store.User,
	action, jobName string, revision int64, applyErr error) {
	if s.deps.Audit == nil {
		return
	}
	requestID, _ := r.Context().Value(ctxRequestID{}).(string)
	ip, source := s.clientIP(r)
	entry := audit.NewEntry(r, requestID, ip, source)
	entry.SetType(audit.TypeAdminScheduleApplyFailed).
		SetTarget("job", jobName, jobName).
		SetResult(audit.ResultFailed).
		SetReason("apply_failed").
		SetError(applyErr).
		SetBusiness("job", jobName).
		SetBusiness("action", action).
		SetBusiness("revision", revision).
		SetBusiness("retry_hint", "restart").
		Finalize(http.StatusInternalServerError, 0, 0)
	setAuditActor(entry, actor)
	if err := s.deps.Audit.WriteEntry(r.Context(), entry); err != nil {
		s.deps.Log.Error("write schedule apply_failed audit",
			slog.String("job", jobName), slog.Any("error", err))
	}
}

func parseScheduleRevision(raw string) (int64, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, true
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || value < 0 {
		return 0, false
	}
	return value, true
}

// parseScheduleEnabled treats an absent value as enabled so a minimal save
// form still creates an active plan; only explicit off values pause.
func parseScheduleEnabled(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "0", "false", "off", "no", "pause", "paused":
		return false
	default:
		return true
	}
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

// geoEmbeddedAvailable and geoEmbeddedMetadata are variables so tests can
// cover builds without the built-in MMDB and metadata failures.
var (
	geoEmbeddedAvailable = geo.HasEmbeddedDB
	geoEmbeddedMetadata  = geo.EmbeddedMetadata
)

// geoDatabaseStatus reports whether node naming has a usable MMDB. An external
// file takes precedence over the built-in database; only file metadata is used,
// and the configured path is never rendered.
func (s *Server) geoDatabaseStatus(loc *time.Location) string {
	if loc == nil {
		loc = time.Local
	}
	if info, err := os.Stat(s.deps.Config.GeoDatabasePath()); err == nil && !info.IsDir() {
		return fmt.Sprintf("可用（%s / %s，外部文件）", accountByteSize(info.Size()),
			info.ModTime().In(loc).Format("2006-01-02 15:04"))
	}
	if geoEmbeddedAvailable() {
		return geoEmbeddedStatus(loc)
	}
	return "未配置"
}

// geoEmbeddedStatus describes the database compiled into the binary. It shows
// only metadata: the embedded bytes have no filesystem path.
func geoEmbeddedStatus(loc *time.Location) string {
	meta, err := geoEmbeddedMetadata()
	if err != nil {
		return "可用（内置）"
	}
	parts := make([]string, 0, 3)
	if meta.DatabaseType != "" {
		parts = append(parts, meta.DatabaseType)
	}
	if meta.BuildEpoch > 0 {
		parts = append(parts, time.Unix(meta.BuildEpoch, 0).In(loc).Format("2006-01-02"))
	}
	if meta.Source != "" {
		parts = append(parts, "来源 "+meta.Source)
	}
	if len(parts) == 0 {
		return "可用（内置）"
	}
	return fmt.Sprintf("可用（内置 %s）", strings.Join(parts, " / "))
}

// adminAuditNamingPreview is the read-only naming preview audit type
const adminAuditNamingPreview = "admin.naming.preview"

// adminGeoPreviewRow is one active geo assignment on the read-only preview
// page. Seq is the stored integer; DisplayName already contains the configured
// zero padding.
type adminGeoPreviewRow struct {
	JobName      string
	OriginalName string
	DisplayName  string
	CountryCode  string
	Seq          int
	Source       string
	DBBuild      int64
}

// handleAdminGeoPreview renders every configured job's active naming plan.
// It only reads geo_assignments: previewing never writes assignments or
func (s *Server) handleAdminGeoPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx := r.Context()
	jobNames := s.deps.Jobs.JobNames()
	rows := make([]adminGeoPreviewRow, 0)
	for _, name := range jobNames {
		assignments, err := s.deps.Store.Geo().ListActive(ctx, name)
		if err != nil {
			s.deps.Log.Error("list geo assignments", slog.String("job", name), slog.Any("error", err))
			continue
		}
		for _, a := range assignments {
			rows = append(rows, adminGeoPreviewRow{
				JobName:      a.JobName,
				OriginalName: a.OriginalName,
				DisplayName:  a.DisplayName,
				CountryCode:  a.CountryCode,
				Seq:          a.Seq,
				Source:       a.Source,
				DBBuild:      a.DBBuild,
			})
		}
	}

	s.render(w, r, "jms_geo_preview.html", map[string]any{
		"Title":    "节点命名预览",
		"Rows":     rows,
		"JobCount": len(jobNames),
	})
	s.setAdminViewAudit(w, r, adminAuditNamingPreview, "system", "geo-preview", "")
}

// handleAdminDownloads redirects the removed downloads page to the audit page
// filtered to download.* while keeping any other query parameters.
func (s *Server) handleAdminDownloads(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	q.Set("type", "download")
	location := "/admin/audit"
	if encoded := q.Encode(); encoded != "" {
		location += "?" + encoded
	}
	http.Redirect(w, r, location, http.StatusSeeOther)
}

// handleAdminSystem redirects the old system page to /admin/settings.
func (s *Server) handleAdminSystem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	http.Redirect(w, r, "/admin/settings", http.StatusSeeOther)
}

// handleAdminRuns keeps /admin/runs as a 303 redirect to the settings page.
func (s *Server) handleAdminRuns(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	http.Redirect(w, r, "/admin/settings#runs", http.StatusSeeOther)
}

// handleAdminRunDetail keeps /admin/runs/{id} working by redirecting to the
// run section on the settings page.
func (s *Server) handleAdminRunDetail(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if _, ok := parseIDParam(r.URL.Path, "/admin/runs/"); !ok {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	http.Redirect(w, r, "/admin/settings#runs", http.StatusSeeOther)
}

func (s *Server) handleAdminJobRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.csrfValid(r) {
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/admin/jobs/")
	rest = strings.TrimSuffix(rest, "/")
	idx := strings.LastIndex(rest, "/")
	if idx < 0 {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	name := rest[:idx]
	action := rest[idx+1:]
	if action != "run" {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	if _, ok := s.deps.Jobs.Def(name); !ok {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	ctx := r.Context()
	entry := audit.EntryFromContext(ctx)
	runID, skipped, err := s.deps.Jobs.StartRun(ctx, name, "manual")
	if err != nil {
		if entry != nil {
			entry.SetType(audit.TypeSystemJobRun).
				SetTarget("job", name, name).
				SetResult(audit.ResultFailed).
				SetReason("start_failed").
				SetError(err).
				SetBusiness("skipped", false).
				SetBusiness("trigger", "manual")
		}
		s.deps.Log.Error("start run", slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	if entry != nil {
		result := audit.ResultOK
		if skipped {
			result = audit.ResultSkipped
		}
		entry.SetType(audit.TypeSystemJobRun).
			SetTarget("job", name, name).
			SetResult(result).
			SetBusiness("run_id", runID).
			SetBusiness("skipped", skipped).
			SetBusiness("trigger", "manual")
	}

	accept := r.Header.Get("Accept")
	if strings.Contains(accept, "application/json") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{"run_id": runID, "skipped": skipped})
		return
	}
	http.Redirect(w, r, "/admin/settings#runs", http.StatusSeeOther)
}

// handleAdminEmail keeps /admin/email as a 303 redirect to the settings page.
func (s *Server) handleAdminEmail(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	http.Redirect(w, r, "/admin/settings#email", http.StatusSeeOther)
}

func (s *Server) handleAdminEmailRetry(w http.ResponseWriter, r *http.Request) {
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
	returnTo := adminEmailReturnTo(r.PostFormValue("return_to"))
	id, action, ok := parseIDAction(r.URL.Path, "/admin/email/")
	if !ok || action != "retry" {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	ctx := r.Context()
	email, err := s.deps.Store.Emails().Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	if err != nil {
		s.deps.Log.Error("get email", slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	if email.Status != "failed" {
		// Only failed rows enter the retry queue; replaying an old link must
		// not enqueue or audit the same message twice.
		http.Redirect(w, r, adminEmailRedirectURL(returnTo, "该邮件不是失败状态", "email"), http.StatusSeeOther)
		return
	}
	actor := s.sessionUser(r)
	active, supErr := s.deps.Store.Bounces().ActiveSuppression(ctx, email.ToEmail)
	if supErr != nil {
		s.deps.Log.Error("check retry suppression", slog.Any("error", supErr))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	if active != nil {
		s.auditSuppressedRetryDenied(r, actor, email)
		s.renderError(w, r, http.StatusConflict, "该邮件因收件人被抑制而失败，请先解除抑制后重试")
		return
	}
	if err := s.deps.Store.Emails().Retry(ctx, id, time.Now().Unix()); err != nil {
		s.deps.Log.Error("retry email", slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	s.adminAudit(r, actor, adminActionEmailRetried, "email_outbox", id, map[string]any{
		"previous_status": email.Status,
		"attempts":        email.Attempts,
	})
	s.deps.Mail.Wake()
	http.Redirect(w, r, adminEmailRedirectURL(returnTo, "邮件已重新排队", "email"), http.StatusSeeOther)
}

// dashboardWindows returns the start of today and the start of the 7-day
// window (today plus the previous 6 days) in the configured timezone.
func (s *Server) dashboardWindows(now time.Time) (todayStart, weekStart int64) {
	loc, err := s.deps.Config.Location()
	if err != nil || loc == nil {
		loc = time.Local
	}
	local := now.In(loc)
	today := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, loc)
	return today.Unix(), today.AddDate(0, 0, -6).Unix()
}

// maxLinkExpiryDays caps the legacy days field so that
// time.Duration(days)*24*time.Hour cannot overflow into a past time.
const maxLinkExpiryDays = 36500 // ~100 years

// parseLinkExpiry reads either expires_at (datetime-local), the legacy days
// field, or a clear flag. It returns ok=false for invalid or past times.
func (s *Server) parseLinkExpiry(r *http.Request) (*int64, bool) {
	now := time.Now().Unix()
	if r.PostFormValue("clear") != "" {
		return nil, true
	}
	raw := strings.TrimSpace(r.PostFormValue("expires_at"))
	if raw != "" {
		if raw == "0" {
			return nil, true
		}
		at, ok := s.parseLocalDateTime(raw)
		if !ok || at <= now {
			return nil, false
		}
		return &at, true
	}
	daysStr := strings.TrimSpace(r.PostFormValue("days"))
	if daysStr == "" {
		return nil, true
	}
	days, err := strconv.Atoi(daysStr)
	if err != nil || days <= 0 || days > maxLinkExpiryDays {
		return nil, false
	}
	at := time.Now().Add(time.Duration(days) * 24 * time.Hour).Unix()
	if at <= now {
		return nil, false
	}
	return &at, true
}

func (s *Server) parseLocalDateTime(raw string) (int64, bool) {
	loc, err := s.deps.Config.Location()
	if err != nil || loc == nil {
		loc = time.Local
	}
	for _, layout := range []string{"2006-01-02T15:04", "2006-01-02T15:04:05"} {
		if t, err := time.ParseInLocation(layout, raw, loc); err == nil {
			return t.Unix(), true
		}
	}
	return 0, false
}

func parseInt64Query(r *http.Request, key string) int64 {
	v, _ := strconv.ParseInt(r.URL.Query().Get(key), 10, 64)
	return v
}

func (s *Server) dateQuery(r *http.Request, key string) *int64 {
	raw := strings.TrimSpace(r.URL.Query().Get(key))
	if raw == "" {
		return nil
	}
	loc, err := s.deps.Config.Location()
	if err != nil {
		loc = time.Local
	}
	t, err := time.ParseInLocation("2006-01-02", raw, loc)
	if err != nil {
		return nil
	}
	unix := t.Unix()
	return &unix
}
