package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

func (r *emailRepo) Enqueue(ctx context.Context, e *Email) error {
	e.ToEmail = strings.ToLower(strings.TrimSpace(e.ToEmail))
	if e.Status == "" {
		e.Status = "pending"
	}
	if e.NextAttemptAt == 0 {
		e.NextAttemptAt = e.CreatedAt
	}
	res, err := r.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO email_outbox (to_email, template, payload_json, dedupe_key, status, attempts, next_attempt_at, last_error, created_at, sent_at, user_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ToEmail, e.Template, e.PayloadJSON, e.DedupeKey, e.Status, e.Attempts, e.NextAttemptAt, e.LastError, e.CreatedAt, e.SentAt, e.UserID)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	e.ID = id
	return nil
}

func (r *emailRepo) Get(ctx context.Context, id int64) (*Email, error) {
	var e Email
	var uid sql.NullInt64
	var dk sql.NullString
	var sa sql.NullInt64
	var le sql.NullString
	err := r.db.QueryRowContext(ctx,
		emailCols+` FROM email_outbox WHERE id=?`, id).Scan(&e.ID, &uid, &e.ToEmail, &e.Template, &e.PayloadJSON, &dk, &e.Status, &e.Attempts, &e.NextAttemptAt, &le, &e.CreatedAt, &sa)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	e.UserID = nullInt64Ptr(uid)
	if dk.Valid {
		e.DedupeKey = &dk.String
	}
	if le.Valid {
		e.LastError = le.String
	}
	if sa.Valid {
		e.SentAt = &sa.Int64
	}
	return &e, nil
}

func (r *emailRepo) Claim(ctx context.Context, id int64) error {
	res, err := r.db.ExecContext(ctx,
		`UPDATE email_outbox SET status='sending', attempts=attempts+1 WHERE id=? AND status='pending'`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return errors.New("email not claimable")
	}
	return nil
}

func (r *emailRepo) ClaimNext(ctx context.Context, now int64) (*Email, error) {
	var e Email
	var uid sql.NullInt64
	var dk sql.NullString
	var sa sql.NullInt64
	var le sql.NullString
	err := r.db.QueryRowContext(ctx,
		emailCols+` FROM email_outbox WHERE status='pending' AND next_attempt_at <= ? ORDER BY next_attempt_at, id LIMIT 1`,
		now).Scan(&e.ID, &uid, &e.ToEmail, &e.Template, &e.PayloadJSON, &dk, &e.Status, &e.Attempts, &e.NextAttemptAt, &le, &e.CreatedAt, &sa)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	e.UserID = nullInt64Ptr(uid)
	if dk.Valid {
		e.DedupeKey = &dk.String
	}
	if le.Valid {
		e.LastError = le.String
	}
	if sa.Valid {
		e.SentAt = &sa.Int64
	}
	if err := r.Claim(ctx, e.ID); err != nil {
		return nil, err
	}
	return &e, nil
}

func (r *emailRepo) MarkSent(ctx context.Context, id int64, sentAt int64) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE email_outbox
		 SET status='sent', sent_at=?, payload_json='{}', last_error=NULL, failed_at=NULL
		 WHERE id=?`, sentAt, id)
	return err
}

func (r *emailRepo) MarkRetry(ctx context.Context, id int64, nextAttemptAt int64, attempts int, lastError string) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE email_outbox SET status='pending', next_attempt_at=?, attempts=?, last_error=? WHERE id=?`, nextAttemptAt, attempts, lastError, id)
	return err
}

func (r *emailRepo) MarkFailed(ctx context.Context, id int64, attempts int, lastError string) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE email_outbox
		 SET status='failed', attempts=?, last_error=?, failed_at=unixepoch(), sent_at=NULL
		 WHERE id=?`, attempts, lastError, id)
	return err
}

func (r *emailRepo) Defer(ctx context.Context, id int64, nextAttemptAt int64) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE email_outbox SET next_attempt_at=? WHERE id=?`, nextAttemptAt, id)
	return err
}

func (r *emailRepo) Retry(ctx context.Context, id int64, nextAttemptAt int64) error {
	// Only a failed row may be requeued; sent, pending and sending rows are
	// left untouched. attempts stays as the historical send count.
	_, err := r.db.ExecContext(ctx,
		`UPDATE email_outbox
		 SET status='pending', next_attempt_at=?, failed_at=NULL
		 WHERE id=? AND status='failed'`, nextAttemptAt, id)
	return err
}

func (r *emailRepo) List(ctx context.Context, f EmailFilter) ([]Email, int, error) {
	where, args := buildEmailFilter(f)
	order := ` ORDER BY created_at DESC, id DESC`
	limit := ``
	if f.Limit > 0 {
		limit = fmt.Sprintf(" LIMIT %d OFFSET %d", f.Limit, f.Offset)
	}
	rows, err := r.db.QueryContext(ctx, emailCols+` FROM email_outbox`+where+order+limit, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var list []Email
	for rows.Next() {
		e, err := scanEmail(rows)
		if err != nil {
			return nil, 0, err
		}
		list = append(list, *e)
	}
	var total int
	err = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM email_outbox`+where, args...).Scan(&total)
	return list, total, err
}

func (r *emailRepo) CountFailed(ctx context.Context) (int, error) {
	var c int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM email_outbox WHERE status='failed'`).Scan(&c)
	return c, err
}

func (r *emailRepo) CountSentLastHour(ctx context.Context, toEmail string, since int64) (int, error) {
	var c int
	var err error
	if toEmail != "" {
		err = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM email_outbox WHERE status='sent' AND to_email=? AND sent_at >= ?`, toEmail, since).Scan(&c)
	} else {
		err = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM email_outbox WHERE status='sent' AND sent_at >= ?`, since).Scan(&c)
	}
	return c, err
}

func (r *emailRepo) ResetSending(ctx context.Context, _ int64) error {
	// Any row still "sending" belongs to a process that exited mid-attempt.
	// R3 never retries implicitly: mark it failed so an administrator decides
	// whether to resend it.
	_, err := r.db.ExecContext(ctx,
		`UPDATE email_outbox
		 SET status='failed', last_error='interrupted', failed_at=unixepoch(), sent_at=NULL
		 WHERE status='sending'`)
	return err
}

func (r *emailRepo) DeleteOld(ctx context.Context, before int64) error {
	// Failed rows are kept until an administrator resends or deletes them.
	_, err := r.db.ExecContext(ctx,
		`DELETE FROM email_outbox WHERE status='sent' AND created_at < ?`, before)
	return err
}

func (r *emailRepo) SetUserID(ctx context.Context, id, userID int64) error {
	_, err := r.db.ExecContext(ctx, `UPDATE email_outbox SET user_id=? WHERE id=?`, userID, id)
	return err
}

func (r *emailRepo) DeleteUnsentByUser(ctx context.Context, userID int64, templates []string) (int64, error) {
	q := `DELETE FROM email_outbox WHERE user_id=? AND status <> 'sent'`
	args := []any{userID}
	q, args = appendEmailTemplates(q, args, templates)
	res, err := r.db.ExecContext(ctx, q, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (r *emailRepo) DeleteUnsentByEmail(ctx context.Context, email string, templates []string) (int64, error) {
	q := `DELETE FROM email_outbox WHERE user_id IS NULL AND to_email=? AND status <> 'sent'`
	args := []any{strings.ToLower(strings.TrimSpace(email))}
	q, args = appendEmailTemplates(q, args, templates)
	res, err := r.db.ExecContext(ctx, q, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func appendEmailTemplates(q string, args []any, templates []string) (string, []any) {
	if len(templates) == 0 {
		return q, args
	}
	placeholders := make([]string, 0, len(templates))
	for _, t := range templates {
		placeholders = append(placeholders, "?")
		args = append(args, t)
	}
	return q + ` AND template IN (` + strings.Join(placeholders, ", ") + `)`, args
}

var emailCols = `SELECT id, user_id, to_email, template, payload_json, dedupe_key, status, attempts, next_attempt_at, last_error, created_at, sent_at`

func scanEmail(rows *sql.Rows) (*Email, error) {
	var e Email
	var uid sql.NullInt64
	var dk sql.NullString
	var le sql.NullString
	var sa sql.NullInt64
	err := rows.Scan(&e.ID, &uid, &e.ToEmail, &e.Template, &e.PayloadJSON, &dk, &e.Status, &e.Attempts, &e.NextAttemptAt, &le, &e.CreatedAt, &sa)
	if err != nil {
		return nil, err
	}
	e.UserID = nullInt64Ptr(uid)
	if le.Valid {
		e.LastError = le.String
	}
	if dk.Valid {
		e.DedupeKey = &dk.String
	}
	if sa.Valid {
		e.SentAt = &sa.Int64
	}
	return &e, nil
}

// Delete removes one outbox row. The administrator failure list uses this for
// an explicit delete; cleanup of sent rows still goes through DeleteOld.
func (r *emailRepo) Delete(ctx context.Context, id int64) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM email_outbox WHERE id=?`, id)
	return err
}

func buildEmailFilter(f EmailFilter) (string, []any) {
	var conds []string
	var args []any
	if f.Status != "" {
		conds = append(conds, "status=?")
		args = append(args, f.Status)
	}
	if len(conds) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}
