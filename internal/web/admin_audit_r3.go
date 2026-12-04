package web

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"jms2c/internal/audit"
	"jms2c/internal/store"
)

const (
	adminAuditPageSize = 50
	// adminAuditScanLimit bounds the in-memory user/category filter. The store
	// filter has no OR across actor, target and mail recipient, so the page
	// scans a bounded window and filters before paginating.
	adminAuditScanLimit = 5000
)

// adminAuditFilterView is the filter state rendered back into the form.
type adminAuditFilterView struct {
	Category  string
	UserID    int64
	Result    string
	From      string
	To        string
	RequestID string
}

// auditUserInfo is the current display identity for an audit actor or target.
type auditUserInfo struct {
	Name  string
	Email string
}

// auditUserLabel renders "姓名（邮箱）" and degrades to the single value that
// is present.
func auditUserLabel(name, email string) string {
	name = strings.TrimSpace(name)
	email = strings.TrimSpace(email)
	switch {
	case name == "":
		return email
	case email == "":
		return name
	default:
		return name + "（" + email + "）"
	}
}

// handleAdminAuditR3 renders the single R3 audit page.
func (s *Server) handleAdminAuditR3(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	filter := adminAuditFilterView{
		Category:  strings.TrimSpace(q.Get("type")),
		UserID:    parseInt64Query(r, "user"),
		Result:    normalizeAuditResultFilter(q.Get("result")),
		From:      strings.TrimSpace(q.Get("from")),
		To:        strings.TrimSpace(q.Get("to")),
		RequestID: strings.TrimSpace(q.Get("request_id")),
	}

	// The filter dropdown and actor labels include every role: an administrator
	// is a legitimate actor even though the overview user list is user-only.
	users, _, err := s.deps.Store.Users().List(ctx, store.UserFilter{Limit: 500})
	if err != nil {
		s.deps.Log.Error("list audit users", slog.Any("error", err))
	}

	rows, err := s.scanAuditRows(r, filter)
	if err != nil {
		s.deps.Log.Error("list audit logs", slog.Any("error", err))
	}
	// Resolve stable IDs to current values for display. The stored numeric IDs
	// remain the source of truth; stored actor_name and actor_email may be stale
	// or empty.
	usersByID := make(map[int64]auditUserInfo, len(users))
	for i := range users {
		usersByID[users[i].ID] = auditUserInfo{Name: users[i].Name, Email: users[i].Email}
	}
	for i := range rows {
		if rows[i].ActorID != nil {
			// A stale actor_name/actor_email must not win over the current users
			// row. A missing user falls back to #ID in the template.
			rows[i].ActorName = ""
			rows[i].ActorEmail = ""
			if user, ok := usersByID[*rows[i].ActorID]; ok {
				rows[i].ActorName = user.Name
				rows[i].ActorEmail = user.Email
			}
		} else {
			// Anonymous and system rows keep any stored actor name but never
			// display the stored email.
			rows[i].ActorEmail = ""
		}
		if rows[i].TargetType == "user" || rows[i].TargetType == "link" {
			if id, err := strconv.ParseInt(strings.TrimSpace(rows[i].TargetID), 10, 64); err == nil {
				if user, ok := usersByID[id]; ok {
					if label := auditUserLabel(user.Name, user.Email); label != "" {
						rows[i].TargetLabel = label
					}
				}
			}
			continue
		}
		if strings.TrimSpace(rows[i].TargetLabel) != "" {
			continue
		}
		if rows[i].TargetType == "email" && strings.HasPrefix(rows[i].AuditType, "mail.") {
			business := auditBusinessDetail(rows[i].DetailJSON)
			for _, key := range []string{"email", "to_email"} {
				if value, ok := business[key].(string); ok && value != "" {
					rows[i].TargetLabel = value
					break
				}
			}
		}
	}
	// R3 renders only the business detail. Legacy request/response bodies are
	for i := range rows {
		rows[i].DetailJSON = auditDetailBusinessJSON(rows[i].DetailJSON)
	}
	page := parsePage(r)
	total := len(rows)
	pages := (total + adminAuditPageSize - 1) / adminAuditPageSize
	if pages < 1 {
		pages = 1
	}
	if page > pages {
		page = pages
	}
	start := (page - 1) * adminAuditPageSize
	end := start + adminAuditPageSize
	if start > total {
		start = total
	}
	if end > total {
		end = total
	}

	s.render(w, r, "jms_admin_audit.html", map[string]any{
		"Title":      "审计",
		"AuditLogs":  rows[start:end],
		"Total":      total,
		"Filter":     filter,
		"Users":      users,
		"Pagination": newPagination(r, total, page, adminAuditPageSize),
	})
}

// scanAuditRows loads recent rows matching the date and request_id filters,
// then applies category, result and user filtering in memory.
func (s *Server) scanAuditRows(r *http.Request, filter adminAuditFilterView) ([]store.AuditLog, error) {
	base := store.AuditLogFilter{
		RequestID: filter.RequestID,
		Limit:     200,
	}
	if from := s.dateQuery(r, "from"); from != nil {
		base.From = from
	}
	if to := s.dateQuery(r, "to"); to != nil {
		end := *to + 86399
		base.To = &end
	}
	email := s.userEmailByID(r.Context(), filter.UserID)

	var matched []store.AuditLog
	for len(matched) < adminAuditScanLimit {
		rows, total, err := s.deps.Store.AuditLogs().List(r.Context(), base)
		if err != nil {
			return matched, err
		}
		for i := range rows {
			row := rows[i]
			// Daily maintenance writes only its log line; tolerate legacy rows
			// created before R3 by keeping them out of the audit page.
			if row.AuditType == audit.TypeSystemRetentionRun {
				continue
			}
			if !auditCategoryMatch(filter.Category, row.AuditType) {
				continue
			}
			if filter.Result != "" && audit.CanonicalResult(strings.TrimSpace(row.Result)) != filter.Result {
				continue
			}
			if filter.UserID != 0 && !auditRowMatchesUser(row, filter.UserID, email) {
				continue
			}
			matched = append(matched, row)
			if len(matched) >= adminAuditScanLimit {
				break
			}
		}
		base.Offset += len(rows)
		if len(rows) < 200 || base.Offset >= total {
			break
		}
	}
	return matched, nil
}

func (s *Server) userEmailByID(ctx context.Context, id int64) string {
	if id == 0 {
		return ""
	}
	user, err := s.deps.Store.Users().GetByIDAny(ctx, id)
	if err != nil || user == nil {
		return ""
	}
	return user.Email
}

func normalizeAuditResultFilter(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "success", "ok":
		return audit.ResultSuccess
	case "failure", "failed":
		return audit.ResultFailure
	case "denied":
		return audit.ResultDenied
	default:
		return ""
	}
}

func auditCategoryMatch(category, action string) bool {
	action = strings.TrimSpace(action)
	switch strings.ToLower(strings.TrimSpace(category)) {
	case "":
		return true
	case "account":
		return strings.HasPrefix(action, "account.") ||
			strings.HasPrefix(action, "admin.user") ||
			strings.HasPrefix(action, "auth.") ||
			strings.HasPrefix(action, "link.")
	case "download":
		return strings.HasPrefix(action, "download.")
	case "upstream":
		return action == audit.EventJobUpstreamFetch || action == audit.EventJobArtifactPublish
	case "mail":
		return strings.HasPrefix(action, "mail.")
	case "system":
		return (strings.HasPrefix(action, "job.") &&
			action != audit.EventJobUpstreamFetch && action != audit.EventJobArtifactPublish) ||
			strings.HasPrefix(action, "cli.") ||
			strings.HasPrefix(action, "system.") ||
			strings.HasPrefix(action, "http.")
	default:
		return true
	}
}

// auditRowMatchesUser covers the three R3 user-filter sources: actor, user/link
// target and the mail recipient's detail_json.user_id.
func auditRowMatchesUser(row store.AuditLog, userID int64, email string) bool {
	if row.ActorID != nil && *row.ActorID == userID {
		return true
	}
	if (row.TargetType == "user" || row.TargetType == "link") && row.TargetID == strconv.FormatInt(userID, 10) {
		return true
	}
	business := auditBusinessDetail(row.DetailJSON)
	if numberEqualsUserID(business["user_id"], userID) {
		return true
	}
	if strings.HasPrefix(row.AuditType, "mail.") && email != "" {
		for _, key := range []string{"email", "to_email", "recipient"} {
			if value, ok := business[key].(string); ok && strings.EqualFold(strings.TrimSpace(value), email) {
				return true
			}
		}
	}
	return false
}

func auditBusinessDetail(detailJSON string) map[string]any {
	detailJSON = strings.TrimSpace(detailJSON)
	if detailJSON == "" {
		return nil
	}
	var detail struct {
		Business map[string]any `json:"business"`
	}
	if err := json.Unmarshal([]byte(detailJSON), &detail); err != nil {
		return nil
	}
	return detail.Business
}

// auditDetailBusinessJSON keeps only non-empty detail_json.business. Legacy
// request/response bodies and empty business objects are dropped so the audit
// dialog never renders HTTP material that R3 does not store.
func auditDetailBusinessJSON(detailJSON string) string {
	business := auditBusinessDetail(detailJSON)
	if len(business) == 0 {
		return ""
	}
	out, err := json.MarshalIndent(business, "", "  ")
	if err != nil {
		return ""
	}
	return string(out)
}

func numberEqualsUserID(value any, userID int64) bool {
	switch v := value.(type) {
	case float64:
		return int64(v) == userID
	case json.Number:
		n, err := v.Int64()
		return err == nil && n == userID
	case int64:
		return v == userID
	case int:
		return int64(v) == userID
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		return err == nil && n == userID
	default:
		return false
	}
}
