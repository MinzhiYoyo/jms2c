package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

const (
	auditLogDefaultLimit = 50
	auditLogMaxLimit     = 200
)

const auditLogColumns = `SELECT
	id, audit_type, created_at, request_id, source,
	actor_id, actor_role, actor_name, actor_email,
	ip, ip_source,
	method, protocol, host, path, query, request_content_type, request_bytes,
	status_code, response_content_type, response_bytes, duration_ms,
	result, reason, error,
	target_type, target_id, target_label,
	user_agent, referer, accept_language,
	device_type, os_name, os_version, client_name, client_version,
	browser_name, browser_version,
	detail_json, link_id`

func (r *auditLogRepo) Create(ctx context.Context, l *AuditLog) (int64, error) {
	if l.CreatedAt == 0 {
		l.CreatedAt = unixNow()
	}
	if strings.TrimSpace(l.Source) == "" {
		l.Source = "web"
	}
	if strings.TrimSpace(l.Result) == "" {
		l.Result = "ok"
	}
	if strings.TrimSpace(l.DetailJSON) == "" {
		l.DetailJSON = "{}"
	}

	res, err := r.db.ExecContext(ctx,
		`INSERT INTO audit_logs (
			audit_type, created_at, request_id, source,
			actor_id, actor_role, actor_name, actor_email,
			ip, ip_source,
			method, protocol, host, path, query,
			request_content_type, request_bytes,
			status_code, response_content_type, response_bytes, duration_ms,
			result, reason, error,
			target_type, target_id, target_label,
			user_agent, referer, accept_language,
			device_type, os_name, os_version, client_name, client_version,
			browser_name, browser_version,
			detail_json, link_id
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		l.AuditType, l.CreatedAt, l.RequestID, l.Source,
		l.ActorID, l.ActorRole, l.ActorName, l.ActorEmail,
		l.IP, l.IPSource,
		l.Method, l.Protocol, l.Host, l.Path, l.Query,
		l.RequestContentType, l.RequestBytes,
		l.StatusCode, l.ResponseContentType, l.ResponseBytes, l.DurationMs,
		l.Result, l.Reason, l.Error,
		l.TargetType, l.TargetID, l.TargetLabel,
		l.UserAgent, l.Referer, l.AcceptLanguage,
		l.DeviceType, l.OSName, l.OSVersion, l.ClientName, l.ClientVersion,
		l.BrowserName, l.BrowserVersion,
		l.DetailJSON, l.LinkID,
	)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	l.ID = id
	return id, nil
}

func (r *auditLogRepo) Get(ctx context.Context, id int64) (*AuditLog, error) {
	row := r.db.QueryRowContext(ctx, auditLogColumns+` FROM audit_logs WHERE id = ?`, id)
	l, err := scanAuditLog(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return l, nil
}

func (r *auditLogRepo) List(ctx context.Context, f AuditLogFilter) ([]AuditLog, int, error) {
	where, args := buildAuditLogFilter(f)
	limit, offset := normalizeAuditLogPage(f.Limit, f.Offset)

	pageArgs := append(append([]any{}, args...), limit, offset)
	rows, err := r.db.QueryContext(ctx,
		auditLogColumns+` FROM audit_logs`+where+` ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`,
		pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var list []AuditLog
	for rows.Next() {
		l, err := scanAuditLog(rows)
		if err != nil {
			return nil, 0, err
		}
		list = append(list, *l)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	total, err := r.Count(ctx, f)
	if err != nil {
		return nil, 0, err
	}
	return list, total, nil
}

func (r *auditLogRepo) Count(ctx context.Context, f AuditLogFilter) (int, error) {
	where, args := buildAuditLogFilter(f)
	var total int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs`+where, args...).Scan(&total)
	return total, err
}

func (r *auditLogRepo) DeleteBefore(ctx context.Context, types []string, before int64) (int64, error) {
	q := `DELETE FROM audit_logs WHERE created_at < ?`
	args := []any{before}
	if len(types) > 0 {
		placeholders := make([]string, 0, len(types))
		for _, t := range types {
			placeholders = append(placeholders, "?")
			args = append(args, t)
		}
		q += ` AND audit_type IN (` + strings.Join(placeholders, ", ") + `)`
	}
	res, err := r.db.ExecContext(ctx, q, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func scanAuditLog(scanner rowScanner) (*AuditLog, error) {
	var l AuditLog
	var actorID sql.NullInt64
	var linkID sql.NullInt64
	err := scanner.Scan(
		&l.ID, &l.AuditType, &l.CreatedAt, &l.RequestID, &l.Source,
		&actorID, &l.ActorRole, &l.ActorName, &l.ActorEmail,
		&l.IP, &l.IPSource,
		&l.Method, &l.Protocol, &l.Host, &l.Path, &l.Query,
		&l.RequestContentType, &l.RequestBytes,
		&l.StatusCode, &l.ResponseContentType, &l.ResponseBytes, &l.DurationMs,
		&l.Result, &l.Reason, &l.Error,
		&l.TargetType, &l.TargetID, &l.TargetLabel,
		&l.UserAgent, &l.Referer, &l.AcceptLanguage,
		&l.DeviceType, &l.OSName, &l.OSVersion, &l.ClientName, &l.ClientVersion,
		&l.BrowserName, &l.BrowserVersion,
		&l.DetailJSON, &linkID,
	)
	if err != nil {
		return nil, err
	}
	if actorID.Valid {
		l.ActorID = &actorID.Int64
	}
	if linkID.Valid {
		l.LinkID = &linkID.Int64
	}
	return &l, nil
}

func normalizeAuditLogPage(limit, offset int) (int, int) {
	if limit <= 0 {
		limit = auditLogDefaultLimit
	}
	if limit > auditLogMaxLimit {
		limit = auditLogMaxLimit
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

func buildAuditLogFilter(f AuditLogFilter) (string, []any) {
	var conds []string
	var args []any

	if t := strings.TrimSpace(f.AuditType); t != "" {
		switch {
		case strings.HasSuffix(t, "*"):
			conds = append(conds, "audit_type LIKE ?")
			args = append(args, strings.TrimSuffix(t, "*")+"%")
		case strings.HasSuffix(t, "."):
			conds = append(conds, "audit_type LIKE ?")
			args = append(args, t+"%")
		default:
			conds = append(conds, "audit_type = ?")
			args = append(args, t)
		}
	}
	if v := strings.TrimSpace(f.Result); v != "" {
		conds = append(conds, "result = ?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.Reason); v != "" {
		conds = append(conds, "reason = ?")
		args = append(args, v)
	}
	if f.ActorID != 0 {
		conds = append(conds, "actor_id = ?")
		args = append(args, f.ActorID)
	}
	if v := strings.TrimSpace(f.TargetType); v != "" {
		conds = append(conds, "target_type = ?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.TargetID); v != "" {
		conds = append(conds, "target_id = ?")
		args = append(args, v)
	}
	if f.LinkID != nil {
		conds = append(conds, "link_id = ?")
		args = append(args, *f.LinkID)
	}
	if v := strings.TrimSpace(f.RequestID); v != "" {
		conds = append(conds, "request_id = ?")
		args = append(args, v)
	}
	if f.StatusCode != nil {
		conds = append(conds, "status_code = ?")
		args = append(args, *f.StatusCode)
	}
	if v := strings.TrimSpace(f.IP); v != "" {
		conds = append(conds, "ip = ?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.Source); v != "" {
		conds = append(conds, "source = ?")
		args = append(args, v)
	}
	if f.From != nil {
		conds = append(conds, "created_at >= ?")
		args = append(args, *f.From)
	}
	if f.To != nil {
		conds = append(conds, "created_at <= ?")
		args = append(args, *f.To)
	}
	if len(conds) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}
