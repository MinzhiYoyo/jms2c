package web

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"jms2c/internal/audit"
	"jms2c/internal/digest"
	"jms2c/internal/store"
)

// notificationPrefs is the subset of user switches added by migration 0015.
// The store exposes write helpers and aggregate reads only, so the settings
// page resolves the current values through those aggregate queries.
type notificationPrefs struct {
	WeeklyDigest     bool
	NodeDiff         bool
	NodeDiffEditable bool
}

// notificationPrefsFor resolves the weekly digest switch exactly (active
// opted-in candidates) and the effective node-diff switch. Node diff is only
// effective while update mail is enabled; when updates are off the stored
// value is preserved but not visible through the store API, so the form keeps
// it untouched.
func (s *Server) notificationPrefsFor(ctx context.Context, user *store.User) notificationPrefs {
	var prefs notificationPrefs
	if user == nil {
		return prefs
	}
	if candidates, err := s.deps.Store.DigestCandidates(ctx); err != nil {
		s.deps.Log.Error("load digest candidates", "error", err)
	} else {
		for _, candidate := range candidates {
			if candidate.ID == user.ID {
				prefs.WeeklyDigest = true
				break
			}
		}
	}
	if user.NotifyUpdates {
		prefs.NodeDiffEditable = true
		if recipients, err := s.deps.Store.NodeDiffRecipients(ctx); err != nil {
			s.deps.Log.Error("load node diff recipients", "error", err)
		} else {
			prefs.NodeDiff = recipients[user.ID]
		}
	}
	return prefs
}

// applyNotificationPrefs persists the four switches. When updates are off, or
// the form did not render the node-diff switch because updates were off, the
// stored node-diff value is left unchanged.
func (s *Server) applyNotificationPrefs(ctx context.Context, userID int64, updates, expiry, weekly, nodeDiff, nodeDiffEditable bool, current notificationPrefs) (bool, error) {
	if err := s.deps.Store.Users().SetNotifications(ctx, userID, updates, expiry); err != nil {
		return current.NodeDiff, err
	}
	if err := s.deps.Store.SetWeeklyDigest(ctx, userID, weekly); err != nil {
		return current.NodeDiff, err
	}
	effectiveNodeDiff := current.NodeDiff
	if updates && nodeDiffEditable {
		if err := s.deps.Store.SetNodeDiffNotify(ctx, userID, nodeDiff); err != nil {
			return current.NodeDiff, err
		}
		effectiveNodeDiff = nodeDiff
	}
	if !weekly && s.deps.Digest != nil {
		if err := s.deps.Digest.CancelPendingWeekly(ctx, userID); err != nil {
			s.deps.Log.Warn("cancel pending weekly digest", "user_id", userID, "error", err)
		}
	}
	return effectiveNodeDiff, nil
}

// handleAccountDigestUnsubscribe serves the public, token-based unsubscribe
// link. GET only shows a confirmation page; POST performs the change. Neither
// response carries the token in a header or writes it to audit.
func (s *Server) handleAccountDigestUnsubscribe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")

	switch r.Method {
	case http.MethodGet:
		token := r.URL.Query().Get("token")
		if _, status, _ := s.validateDigestUnsubscribeToken(r.Context(), token); status != http.StatusOK {
			s.renderDigestUnsubscribe(w, r, status, "", false, false)
			return
		}
		s.renderDigestUnsubscribe(w, r, http.StatusOK, token, false, false)
	case http.MethodPost:
		if !s.csrfValid(r) {
			s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
			return
		}
		if err := r.ParseForm(); err != nil {
			s.renderError(w, r, http.StatusBadRequest, "表单无效")
			return
		}
		token := r.PostFormValue("token")
		if token == "" {
			token = r.URL.Query().Get("token")
		}
		user, status, reason := s.validateDigestUnsubscribeToken(r.Context(), token)
		if status != http.StatusOK {
			s.auditDigestUnsubscribe(r, nil, audit.ResultDenied, reason, false)
			s.renderDigestUnsubscribe(w, r, status, "", false, false)
			return
		}
		already := !s.notificationPrefsFor(r.Context(), user).WeeklyDigest
		if s.deps.Digest == nil {
			s.deps.Log.Error("digest service not configured")
			s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		if err := s.deps.Digest.Unsubscribe(r.Context(), user.ID); err != nil {
			s.deps.Log.Error("unsubscribe weekly digest", "user_id", user.ID, "error", err)
			s.renderError(w, r, http.StatusInternalServerError, "退订失败，请稍后重试")
			return
		}
		s.auditDigestUnsubscribe(r, user, audit.ResultOK, "unsubscribed", already)
		s.renderDigestUnsubscribe(w, r, http.StatusOK, "", true, already)
	default:
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

// validateDigestUnsubscribeToken returns the user and a render status. Invalid,
// expired or unknown tokens are indistinguishable to the caller except for the
// 410 page text, which never confirms whether an address exists.
func (s *Server) validateDigestUnsubscribeToken(ctx context.Context, token string) (*store.User, int, string) {
	if s.deps.Digest == nil {
		return nil, http.StatusGone, "invalid_token"
	}
	userID, err := s.deps.Digest.ValidateUnsubscribeToken(token, time.Now())
	if err != nil {
		if errors.Is(err, digest.ErrExpiredUnsubscribeToken) {
			return nil, http.StatusGone, "expired_token"
		}
		return nil, http.StatusGone, "invalid_token"
	}
	user, err := s.deps.Store.Users().GetByID(ctx, userID)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.deps.Log.Error("load unsubscribe user", "user_id", userID, "error", err)
		}
		return nil, http.StatusGone, "invalid_token"
	}
	return user, http.StatusOK, ""
}

// renderDigestUnsubscribe renders the confirmation or result page. The page
// never shows an email address, name, token fragment or account metadata.
func (s *Server) renderDigestUnsubscribe(w http.ResponseWriter, r *http.Request, status int, token string, done, already bool) {
	s.renderStatus(w, r, "jms_digest_unsubscribe.html", status, map[string]any{
		"Title":   "退订每周摘要",
		"Token":   token,
		"Done":    done,
		"Already": already,
		"Invalid": status == http.StatusGone,
	})
}

// auditDigestUnsubscribe writes account.digest.unsubscribe with the token's
// user as actor. The token itself is never part of the audit detail.
func (s *Server) auditDigestUnsubscribe(r *http.Request, user *store.User, result, reason string, already bool) {
	entry := audit.EntryFromContext(r.Context())
	if entry == nil {
		return
	}
	entry.SetSource("web").
		SetType("account.digest.unsubscribe").
		SetResult(result).
		SetBusiness("already_unsubscribed", already)
	if user != nil {
		actorID := user.ID
		entry.SetActor(&actorID, user.Role, user.Name, user.Email).
			SetTarget("user", strconv.FormatInt(user.ID, 10), user.Email)
	}
	if reason != "" && result != audit.ResultOK {
		entry.SetReason(reason)
	}
}
