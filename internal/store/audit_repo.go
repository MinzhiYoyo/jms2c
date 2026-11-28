package store

import (
	"context"
	"database/sql"
	"strings"
)

func (r *auditRepo) Insert(ctx context.Context, a *AuditEvent) error {
	res, err := r.db.ExecContext(ctx,
		`INSERT INTO audit_events (actor_id, actor_role, action, target_type, target_id, detail_json, ip_hash, ip_raw, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ActorID, a.ActorRole, a.Action, a.TargetType, a.TargetID, a.DetailJSON, a.IPHash, a.IPRaw, a.CreatedAt)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	a.ID = id
	return nil
}

func (r *auditRepo) List(ctx context.Context, f AuditFilter) ([]AuditEvent, int, error) {
	where, args := buildAuditFilter(f)
	order := ` ORDER BY created_at DESC, id DESC`
	limit := ``
	if f.Limit > 0 {
		limit = ` LIMIT ? OFFSET ?`
		args = append(args, f.Limit, f.Offset)
	}
	rows, err := r.db.QueryContext(ctx, auditCols+` FROM audit_events`+where+order+limit, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var list []AuditEvent
	for rows.Next() {
		a, err := scanAudit(rows)
		if err != nil {
			return nil, 0, err
		}
		list = append(list, *a)
	}
	var total int
	countArgs := args
	if f.Limit > 0 {
		countArgs = args[:len(args)-2]
	}
	err = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events`+where, countArgs...).Scan(&total)
	return list, total, err
}

func (r *auditRepo) ListForTarget(ctx context.Context, targetType, targetID string, limit, offset int) ([]AuditEvent, int, error) {
	return r.List(ctx, AuditFilter{TargetType: targetType, TargetID: targetID, Limit: limit, Offset: offset})
}

func (r *auditRepo) DeleteOld(ctx context.Context, before int64) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM audit_events WHERE created_at < ?`, before)
	return err
}

var auditCols = `SELECT id, actor_id, actor_role, action, target_type, target_id, detail_json, ip_hash, ip_raw, created_at`

func scanAudit(rows *sql.Rows) (*AuditEvent, error) {
	var a AuditEvent
	var aid sql.NullInt64
	err := rows.Scan(&a.ID, &aid, &a.ActorRole, &a.Action, &a.TargetType, &a.TargetID, &a.DetailJSON, &a.IPHash, &a.IPRaw, &a.CreatedAt)
	if err != nil {
		return nil, err
	}
	if aid.Valid {
		a.ActorID = &aid.Int64
	}
	return &a, nil
}

func buildAuditFilter(f AuditFilter) (string, []any) {
	var conds []string
	var args []any
	if f.ActorID != 0 {
		conds = append(conds, "actor_id=?")
		args = append(args, f.ActorID)
	}
	if f.Action != "" {
		conds = append(conds, "action=?")
		args = append(args, f.Action)
	}
	if f.TargetType != "" {
		conds = append(conds, "target_type=?")
		args = append(args, f.TargetType)
	}
	if f.TargetID != "" {
		conds = append(conds, "target_id=?")
		args = append(args, f.TargetID)
	}
	if len(conds) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}
