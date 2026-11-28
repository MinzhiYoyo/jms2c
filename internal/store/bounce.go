package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// BounceKind values match the email_bounces.kind CHECK constraint.
const (
	BounceKindHard    = "hard"
	BounceKindSoft    = "soft"
	BounceKindMessage = "message"
	BounceKindDSN     = "dsn"
)

// BounceSource values match the email_bounces.source CHECK constraint.
const (
	BounceSourceSMTP   = "smtp"
	BounceSourceDSN    = "dsn"
	BounceSourceManual = "manual"
)

// Suppression reasons match the email_suppressions.reason CHECK constraint.
const (
	SuppressionReasonHardBounce = "hard_bounce"
	SuppressionReasonManual     = "manual"
)

// maxBounceDiagnosticBytes caps diagnostic text stored in email_bounces.
const maxBounceDiagnosticBytes = 2 << 10

// EmailBounce is one row of email_bounces. Email and MessageID are stored
// normalized (trimmed, lowercased address; Message-ID without angle brackets).
type EmailBounce struct {
	ID             int64
	Email          string
	UserID         *int64
	OutboxID       *int64
	Template       string
	Kind           string
	Source         string
	SMTPCode       int
	EnhancedStatus string
	Diagnostic     string
	MessageID      string
	CreatedAt      int64
}

// EmailSuppression is one row of email_suppressions. ReleasedAt nil means the
// suppression is active.
type EmailSuppression struct {
	ID            int64
	Email         string
	UserID        *int64
	Reason        string
	BounceID      *int64
	CreatedBy     *int64
	CreatedAt     int64
	ReleasedBy    *int64
	ReleasedAt    *int64
	ReleaseReason string
}

// Active reports whether the suppression still blocks delivery.
func (s *EmailSuppression) Active() bool {
	return s != nil && s.ReleasedAt == nil
}

// BounceFilter selects email_bounces rows.
type BounceFilter struct {
	Email    string
	Kind     string
	Source   string
	Template string
	From     *int64
	To       *int64
	Limit    int
	Offset   int
}

// SuppressionFilter selects email_suppressions rows. Status is one of
// "active", "released" or "all" (empty is "all").
type SuppressionFilter struct {
	Email  string
	Status string
	Limit  int
	Offset int
}

// BounceOutbox is the outbox context matched by a DSN Message-ID.
type BounceOutbox struct {
	ID       int64
	Email    string
	Template string
	UserID   *int64
}

// BounceRepo persists bounces and recipient suppressions and exposes the
// outbox helpers needed to match DSNs without changing the EmailRepo surface.
type BounceRepo interface {
	InsertBounce(ctx context.Context, b *EmailBounce) (id int64, inserted bool, err error)
	ActiveSuppression(ctx context.Context, email string) (*EmailSuppression, error)
	Suppress(ctx context.Context, email, reason string, bounceID *int64, createdBy *int64) (*EmailSuppression, bool, error)
	ReleaseSuppression(ctx context.Context, id int64, by int64, reason string) error
	ListBounces(ctx context.Context, f BounceFilter) ([]EmailBounce, int, error)
	ListSuppressions(ctx context.Context, f SuppressionFilter) ([]EmailSuppression, int, error)
	CountActiveSuppressions(ctx context.Context) (int, error)
	CleanupBouncesBefore(ctx context.Context, before int64) (int64, error)
	CleanupSuppressionsBefore(ctx context.Context, before int64) (int64, error)

	SetOutboxMessageID(ctx context.Context, outboxID int64, messageID string) error
	OutboxMessageID(ctx context.Context, outboxID int64) (string, error)
	FindOutboxByMessageID(ctx context.Context, messageID string) (*BounceOutbox, error)
	RecentDSNExists(ctx context.Context, email, status, diagnostic string, since int64) (bool, error)
}

type bounceRepo struct{ db execer }

// Bounces returns the bounce/suppression repository.
func (s *Store) Bounces() BounceRepo { return &bounceRepo{s.db} }

// Bounces returns the bounce/suppression repository bound to the transaction.
func (tx *Tx) Bounces() BounceRepo { return &bounceRepo{tx.db} }

func (r *bounceRepo) InsertBounce(ctx context.Context, b *EmailBounce) (int64, bool, error) {
	if b == nil {
		return 0, false, errors.New("store: nil bounce")
	}
	b.Email = normalizeBounceEmail(b.Email)
	b.MessageID = normalizeBounceMessageID(b.MessageID)
	b.EnhancedStatus = strings.TrimSpace(b.EnhancedStatus)
	b.Diagnostic = sanitizeBounceDiagnostic(b.Diagnostic)
	if b.CreatedAt == 0 {
		b.CreatedAt = time.Now().Unix()
	}
	switch b.Kind {
	case BounceKindHard, BounceKindSoft, BounceKindMessage, BounceKindDSN:
	default:
		return 0, false, fmt.Errorf("store: invalid bounce kind %q", b.Kind)
	}
	switch b.Source {
	case BounceSourceSMTP, BounceSourceDSN, BounceSourceManual:
	default:
		return 0, false, fmt.Errorf("store: invalid bounce source %q", b.Source)
	}

	res, err := r.db.ExecContext(ctx, `
		INSERT INTO email_bounces (
			email, user_id, outbox_id, template, kind, source,
			smtp_code, enhanced_status, diagnostic, message_id, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		b.Email, nullInt64(b.UserID), nullInt64(b.OutboxID), b.Template, b.Kind, b.Source,
		b.SMTPCode, b.EnhancedStatus, b.Diagnostic, b.MessageID, b.CreatedAt)
	if err != nil {
		// ux_email_bounces_dsn makes repeated DSNs for the same
		// (message_id, email) a no-op.
		if b.Source == BounceSourceDSN && b.MessageID != "" && isUniqueConstraintError(err) {
			return 0, false, nil
		}
		return 0, false, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, false, err
	}
	b.ID = id
	return id, true, nil
}

func (r *bounceRepo) ActiveSuppression(ctx context.Context, email string) (*EmailSuppression, error) {
	return r.activeSuppression(ctx, normalizeBounceEmail(email))
}

func (r *bounceRepo) activeSuppression(ctx context.Context, email string) (*EmailSuppression, error) {
	row := r.db.QueryRowContext(ctx,
		suppressionCols+` FROM email_suppressions WHERE email=? AND released_at IS NULL ORDER BY created_at DESC, id DESC LIMIT 1`,
		email)
	sup, err := scanSuppression(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return sup, nil
}

func (r *bounceRepo) Suppress(ctx context.Context, email, reason string, bounceID *int64, createdBy *int64) (*EmailSuppression, bool, error) {
	email = normalizeBounceEmail(email)
	if email == "" {
		return nil, false, errors.New("store: empty suppression email")
	}
	switch reason {
	case SuppressionReasonHardBounce, SuppressionReasonManual:
	default:
		return nil, false, fmt.Errorf("store: invalid suppression reason %q", reason)
	}

	res, err := r.db.ExecContext(ctx, `
		INSERT OR IGNORE INTO email_suppressions (
			email, reason, bounce_id, created_by, created_at
		) VALUES (?, ?, ?, ?, ?)`,
		email, reason, nullInt64(bounceID), nullInt64(createdBy), time.Now().Unix())
	if err != nil {
		return nil, false, err
	}
	inserted, err := res.RowsAffected()
	if err != nil {
		return nil, false, err
	}
	active, err := r.activeSuppression(ctx, email)
	if err != nil {
		return nil, false, err
	}
	if active == nil {
		// The insert was ignored for a reason other than the active unique
		// index (for example a CHECK failure); surface a useful error.
		return nil, false, fmt.Errorf("store: suppression for %s was not created", maskBounceEmail(email))
	}
	return active, inserted > 0, nil
}

func (r *bounceRepo) ReleaseSuppression(ctx context.Context, id int64, by int64, reason string) error {
	res, err := r.db.ExecContext(ctx, `
		UPDATE email_suppressions
		SET released_by=?, released_at=?, release_reason=?
		WHERE id=? AND released_at IS NULL`,
		by, time.Now().Unix(), sanitizeBounceDiagnostic(reason), id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *bounceRepo) ListBounces(ctx context.Context, f BounceFilter) ([]EmailBounce, int, error) {
	where, args := buildBounceFilter(f)
	order := ` ORDER BY created_at DESC, id DESC`
	limit := ""
	if f.Limit > 0 {
		limit = fmt.Sprintf(" LIMIT %d OFFSET %d", f.Limit, f.Offset)
	}
	rows, err := r.db.QueryContext(ctx, bounceCols+` FROM email_bounces`+where+order+limit, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var list []EmailBounce
	for rows.Next() {
		b, err := scanBounce(rows)
		if err != nil {
			return nil, 0, err
		}
		list = append(list, *b)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	var total int
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM email_bounces`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	return list, total, nil
}

func (r *bounceRepo) ListSuppressions(ctx context.Context, f SuppressionFilter) ([]EmailSuppression, int, error) {
	where, args := buildSuppressionFilter(f)
	order := ` ORDER BY created_at DESC, id DESC`
	limit := ""
	if f.Limit > 0 {
		limit = fmt.Sprintf(" LIMIT %d OFFSET %d", f.Limit, f.Offset)
	}
	rows, err := r.db.QueryContext(ctx, suppressionCols+` FROM email_suppressions`+where+order+limit, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var list []EmailSuppression
	for rows.Next() {
		s, err := scanSuppression(rows)
		if err != nil {
			return nil, 0, err
		}
		list = append(list, *s)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	var total int
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM email_suppressions`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	return list, total, nil
}

func (r *bounceRepo) CountActiveSuppressions(ctx context.Context) (int, error) {
	var count int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM email_suppressions WHERE released_at IS NULL`).Scan(&count)
	return count, err
}

func (r *bounceRepo) CleanupBouncesBefore(ctx context.Context, before int64) (int64, error) {
	res, err := r.db.ExecContext(ctx, `DELETE FROM email_bounces WHERE created_at < ?`, before)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CleanupSuppressionsBefore deletes released suppressions older than the
// cutoff. Active suppressions are never removed automatically.
func (r *bounceRepo) CleanupSuppressionsBefore(ctx context.Context, before int64) (int64, error) {
	res, err := r.db.ExecContext(ctx,
		`DELETE FROM email_suppressions WHERE released_at IS NOT NULL AND released_at < ?`, before)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (r *bounceRepo) SetOutboxMessageID(ctx context.Context, outboxID int64, messageID string) error {
	res, err := r.db.ExecContext(ctx,
		`UPDATE email_outbox SET message_id=? WHERE id=?`,
		normalizeBounceMessageID(messageID), outboxID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *bounceRepo) OutboxMessageID(ctx context.Context, outboxID int64) (string, error) {
	var messageID string
	err := r.db.QueryRowContext(ctx,
		`SELECT message_id FROM email_outbox WHERE id=?`, outboxID).Scan(&messageID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return normalizeBounceMessageID(messageID), err
}

func (r *bounceRepo) FindOutboxByMessageID(ctx context.Context, messageID string) (*BounceOutbox, error) {
	normalized := normalizeBounceMessageID(messageID)
	if normalized == "" {
		return nil, ErrNotFound
	}
	candidates := []string{normalized, "<" + normalized + ">"}
	row := r.db.QueryRowContext(ctx, `
		SELECT id, to_email, template, user_id
		FROM email_outbox
		WHERE message_id IN (?, ?)
		ORDER BY id DESC
		LIMIT 1`,
		candidates[0], candidates[1])
	var out BounceOutbox
	var userID sql.NullInt64
	err := row.Scan(&out.ID, &out.Email, &out.Template, &userID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	out.UserID = nullInt64Ptr(userID)
	return &out, nil
}

// RecentDSNExists reports whether a DSN bounce with the same recipient,
// enhanced status and first 128 diagnostic bytes was stored at or after since.
// It implements the 24-hour fallback dedupe for DSNs without a Message-ID.
func (r *bounceRepo) RecentDSNExists(ctx context.Context, email, status, diagnostic string, since int64) (bool, error) {
	email = normalizeBounceEmail(email)
	status = strings.TrimSpace(status)
	prefix := diagnosticPrefix(diagnostic, 128)

	rows, err := r.db.QueryContext(ctx, `
		SELECT enhanced_status, diagnostic
		FROM email_bounces
		WHERE source='dsn' AND email=? AND created_at >= ?`,
		email, since)
	if err != nil {
		return false, err
	}
	defer rows.Close()

	for rows.Next() {
		var storedStatus, storedDiagnostic string
		if err := rows.Scan(&storedStatus, &storedDiagnostic); err != nil {
			return false, err
		}
		if strings.TrimSpace(storedStatus) == status &&
			diagnosticPrefix(storedDiagnostic, 128) == prefix {
			return true, nil
		}
	}
	return false, rows.Err()
}

var bounceCols = `SELECT id, email, user_id, outbox_id, template, kind, source, smtp_code, enhanced_status, diagnostic, message_id, created_at`

var suppressionCols = `SELECT id, email, user_id, reason, bounce_id, created_by, created_at, released_by, released_at, release_reason`

type bounceRowScanner interface {
	Scan(dest ...any) error
}

func scanBounce(row bounceRowScanner) (*EmailBounce, error) {
	var b EmailBounce
	var userID, outboxID sql.NullInt64
	if err := row.Scan(&b.ID, &b.Email, &userID, &outboxID, &b.Template, &b.Kind, &b.Source,
		&b.SMTPCode, &b.EnhancedStatus, &b.Diagnostic, &b.MessageID, &b.CreatedAt); err != nil {
		return nil, err
	}
	b.UserID = nullInt64Ptr(userID)
	b.OutboxID = nullInt64Ptr(outboxID)
	return &b, nil
}

func scanSuppression(row bounceRowScanner) (*EmailSuppression, error) {
	var s EmailSuppression
	var userID, bounceID, createdBy, releasedBy, releasedAt sql.NullInt64
	if err := row.Scan(&s.ID, &s.Email, &userID, &s.Reason, &bounceID, &createdBy,
		&s.CreatedAt, &releasedBy, &releasedAt, &s.ReleaseReason); err != nil {
		return nil, err
	}
	s.UserID = nullInt64Ptr(userID)
	s.BounceID = nullInt64Ptr(bounceID)
	s.CreatedBy = nullInt64Ptr(createdBy)
	s.ReleasedBy = nullInt64Ptr(releasedBy)
	s.ReleasedAt = nullInt64Ptr(releasedAt)
	return &s, nil
}

func buildBounceFilter(f BounceFilter) (string, []any) {
	var conds []string
	var args []any
	if email := normalizeBounceEmail(f.Email); email != "" {
		conds = append(conds, "email=?")
		args = append(args, email)
	}
	if kind := strings.TrimSpace(f.Kind); kind != "" {
		conds = append(conds, "kind=?")
		args = append(args, kind)
	}
	if source := strings.TrimSpace(f.Source); source != "" {
		conds = append(conds, "source=?")
		args = append(args, source)
	}
	if template := strings.TrimSpace(f.Template); template != "" {
		conds = append(conds, "template=?")
		args = append(args, template)
	}
	if f.From != nil {
		conds = append(conds, "created_at >= ?")
		args = append(args, *f.From)
	}
	if f.To != nil {
		conds = append(conds, "created_at < ?")
		args = append(args, *f.To)
	}
	if len(conds) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

func buildSuppressionFilter(f SuppressionFilter) (string, []any) {
	var conds []string
	var args []any
	if email := normalizeBounceEmail(f.Email); email != "" {
		conds = append(conds, "email=?")
		args = append(args, email)
	}
	switch strings.ToLower(strings.TrimSpace(f.Status)) {
	case "", "all":
	case "active":
		conds = append(conds, "released_at IS NULL")
	case "released":
		conds = append(conds, "released_at IS NOT NULL")
	default:
		// An unknown status must not silently widen the query to all rows.
		conds = append(conds, "1=0")
	}
	if len(conds) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

func normalizeBounceEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// normalizeBounceMessageID stores Message-IDs without the RFC angle brackets.
func normalizeBounceMessageID(messageID string) string {
	return strings.Trim(strings.TrimSpace(messageID), "<> \t\r\n")
}

func nullInt64(v *int64) any {
	if v == nil {
		return nil
	}
	return *v
}

func isUniqueConstraintError(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(strings.ToUpper(err.Error()), "UNIQUE CONSTRAINT FAILED")
}

func sanitizeBounceDiagnostic(raw string) string {
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		switch {
		case r < 0x20 || r == 0x7f:
			b.WriteByte(' ')
		case r == '\uFEFF':
		default:
			b.WriteRune(r)
		}
	}
	cleaned := strings.Join(strings.Fields(b.String()), " ")
	return truncateBounceUTF8(cleaned, maxBounceDiagnosticBytes)
}

func truncateBounceUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	s = s[:max]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

func diagnosticPrefix(s string, max int) string {
	if len(s) <= max {
		return s
	}
	s = s[:max]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// maskBounceEmail keeps error messages useful without echoing a full address.
func maskBounceEmail(email string) string {
	at := strings.LastIndexByte(email, '@')
	if at <= 0 {
		return "***"
	}
	local := email[:at]
	if len(local) > 1 {
		local = local[:1]
	}
	return local + "***" + email[at:]
}
