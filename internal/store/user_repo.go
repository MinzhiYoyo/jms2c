package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

func (r *userRepo) Create(ctx context.Context, u *User) error {
	u.Email = strings.ToLower(strings.TrimSpace(u.Email))
	if u.Role == "" {
		u.Role = "user"
	}
	if u.Status == "" {
		u.Status = "invited"
	}
	if u.LinkVersion == 0 {
		u.LinkVersion = 1
	}
	u.UserEnabled = true
	u.NotifyExpiry = true
	if u.CreatedAt == 0 {
		u.CreatedAt = unixNow()
	}
	if u.UpdatedAt == 0 {
		u.UpdatedAt = u.CreatedAt
	}
	res, err := r.db.ExecContext(ctx,
		`INSERT INTO users (email, name, password_hash, role, status, email_verified_at, link_version, user_enabled, admin_blocked, link_expires_at, last_rotated_at, last_expiry_reminder_at, last_expiry_reminder_for, notify_updates, notify_expiry, created_at, updated_at, last_login_at, disabled_at, deleted_at, deleted_from_status, restored_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.Email, u.Name, u.PasswordHash, u.Role, u.Status, u.EmailVerifiedAt, u.LinkVersion, boolInt(u.UserEnabled), boolInt(u.AdminBlocked), u.LinkExpiresAt, u.LastRotatedAt, u.LastExpiryReminderAt, u.LastExpiryReminderFor, boolInt(u.NotifyUpdates), boolInt(u.NotifyExpiry), u.CreatedAt, u.UpdatedAt, u.LastLoginAt, u.DisabledAt, u.DeletedAt, u.DeletedFromStatus, u.RestoredAt,
	)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	u.ID = id
	// Create the default link in the same execer as the account. When callers
	// supply a Tx this is atomic with the users row; a direct Store call still
	// writes both rows before returning. Migration 0009 creates default links
	// only for accounts that predate v0.8.
	_, err = r.db.ExecContext(ctx,
		`INSERT INTO user_links (user_id, name, token_version, user_enabled, admin_blocked, expires_at, is_default, last_rotated_at, last_expiry_reminder_at, last_expiry_reminder_for, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)`,
		u.ID, DefaultLinkName, u.LinkVersion, boolInt(u.UserEnabled), boolInt(u.AdminBlocked),
		u.LinkExpiresAt, u.LastRotatedAt, u.LastExpiryReminderAt, u.LastExpiryReminderFor,
		u.CreatedAt, u.UpdatedAt,
	)
	if err != nil {
		return err
	}
	return nil
}

func (r *userRepo) GetByID(ctx context.Context, id int64) (*User, error) {
	row := r.db.QueryRowContext(ctx, userCols+` FROM users WHERE id=? AND deleted_at IS NULL`, id)
	return scanUser(row)
}

func (r *userRepo) GetByIDAny(ctx context.Context, id int64) (*User, error) {
	row := r.db.QueryRowContext(ctx, userCols+` FROM users WHERE id=?`, id)
	return scanUser(row)
}

func (r *userRepo) GetByEmail(ctx context.Context, email string) (*User, error) {
	row := r.db.QueryRowContext(ctx, userCols+` FROM users WHERE email=? AND deleted_at IS NULL`,
		strings.ToLower(strings.TrimSpace(email)))
	return scanUser(row)
}

func (r *userRepo) List(ctx context.Context, f UserFilter) ([]User, int, error) {
	where, args := buildUserFilter(f)
	order := ` ORDER BY id DESC`
	limit := ``
	if f.Limit > 0 {
		limit = fmt.Sprintf(" LIMIT %d OFFSET %d", f.Limit, f.Offset)
	}
	rows, err := r.db.QueryContext(ctx, userCols+` FROM users`+where+order+limit, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var list []User
	for rows.Next() {
		u, err := scanUserRows(rows)
		if err != nil {
			return nil, 0, err
		}
		list = append(list, *u)
	}
	var total int
	err = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`+where, args...).Scan(&total)
	return list, total, err
}

func (r *userRepo) ListWithStats(ctx context.Context, f UserFilter) ([]UserListRow, int, error) {
	where, args := buildUserFilter(f)
	order := ` ORDER BY id DESC`
	limit := ``
	if f.Limit > 0 {
		limit = fmt.Sprintf(" LIMIT %d OFFSET %d", f.Limit, f.Offset)
	}
	rows, err := r.db.QueryContext(ctx, userListCols+` FROM users`+where+order+limit, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var list []UserListRow
	for rows.Next() {
		row, err := scanUserListRows(rows)
		if err != nil {
			return nil, 0, err
		}
		list = append(list, *row)
	}
	var total int
	err = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`+where, args...).Scan(&total)
	return list, total, err
}

func (r *userRepo) SetEmail(ctx context.Context, id int64, email string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE users SET email=?, updated_at=unixepoch() WHERE id=?`,
		strings.ToLower(strings.TrimSpace(email)), id)
	if err != nil && IsUniqueViolation(err) {
		return fmt.Errorf("%w: %s", ErrEmailConflict, email)
	}
	return err
}

func (r *userRepo) SetName(ctx context.Context, id int64, name string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE users SET name=?, updated_at=unixepoch() WHERE id=?`, name, id)
	return err
}

func (r *userRepo) SetRole(ctx context.Context, id int64, role string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE users SET role=?, updated_at=unixepoch() WHERE id=?`, role, id)
	return err
}

func (r *userRepo) SetPassword(ctx context.Context, id int64, hash string, activate bool) error {
	cols := `password_hash=?, updated_at=unixepoch()`
	args := []any{hash, id}
	if activate {
		cols = `password_hash=?, status='active', email_verified_at=COALESCE(email_verified_at, unixepoch()), updated_at=unixepoch()`
		args = []any{hash, id}
	}
	_, err := r.db.ExecContext(ctx, `UPDATE users SET `+cols+` WHERE id=?`, args...)
	return err
}

func (r *userRepo) SetStatus(ctx context.Context, id int64, status string, disabledAt ...*int64) error {
	var at *int64
	if len(disabledAt) > 0 {
		at = disabledAt[0]
	}
	_, err := r.db.ExecContext(ctx, `UPDATE users SET status=?, disabled_at=?, updated_at=unixepoch() WHERE id=?`, status, at, id)
	return err
}

func (r *userRepo) TouchLogin(ctx context.Context, id int64) error {
	_, err := r.db.ExecContext(ctx, `UPDATE users SET last_login_at=unixepoch(), updated_at=unixepoch() WHERE id=?`, id)
	return err
}

func (r *userRepo) SetNotifications(ctx context.Context, id int64, updates, expiry bool) error {
	_, err := r.db.ExecContext(ctx, `UPDATE users SET notify_updates=?, notify_expiry=?, updated_at=unixepoch() WHERE id=?`, boolInt(updates), boolInt(expiry), id)
	return err
}

func (r *userRepo) SetLinkVersion(ctx context.Context, id int64, v int, rotatedAt *int64) error {
	_, err := r.db.ExecContext(ctx, `UPDATE users SET link_version=?, last_rotated_at=?, updated_at=unixepoch() WHERE id=?`, v, rotatedAt, id)
	return err
}

func (r *userRepo) SetUserEnabled(ctx context.Context, id int64, enabled bool) error {
	_, err := r.db.ExecContext(ctx, `UPDATE users SET user_enabled=?, updated_at=unixepoch() WHERE id=?`, boolInt(enabled), id)
	return err
}

func (r *userRepo) SetAdminBlocked(ctx context.Context, id int64, blocked bool) error {
	_, err := r.db.ExecContext(ctx, `UPDATE users SET admin_blocked=?, updated_at=unixepoch() WHERE id=?`, boolInt(blocked), id)
	return err
}

// SetLinkBlocked toggles the administrator block on an account's direct link.
// It deliberately leaves link_version and user_enabled untouched.
func (r *userRepo) SetLinkBlocked(ctx context.Context, id int64, blocked bool) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE users SET admin_blocked=?, updated_at=unixepoch() WHERE id=? AND deleted_at IS NULL`,
		boolInt(blocked), id)
	return err
}

func (r *userRepo) SetLinkExpiry(ctx context.Context, id int64, at *int64) error {
	_, err := r.db.ExecContext(ctx, `UPDATE users SET link_expires_at=?, updated_at=unixepoch() WHERE id=?`, at, id)
	return err
}

func (r *userRepo) SetLastExpiryReminder(ctx context.Context, id int64, at, forVal int64) error {
	_, err := r.db.ExecContext(ctx, `UPDATE users SET last_expiry_reminder_at=?, last_expiry_reminder_for=?, updated_at=unixepoch() WHERE id=?`, at, forVal, id)
	return err
}

// SoftDelete is the pre-v0.7 convenience delete. It records the current status
// as deleted_from_status so a later Restore can still honour the lifecycle
// rule. New code should call DeleteSoft with an explicit from status.
func (r *userRepo) SoftDelete(ctx context.Context, id int64) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE users
		 SET deleted_from_status=status, status='deleted', deleted_at=unixepoch(), restored_at=NULL, updated_at=unixepoch()
		 WHERE id=? AND deleted_at IS NULL`, id)
	return err
}

// DeleteSoft marks a live account as deleted and remembers the status it had
// before deletion. It returns ErrNotFound when the account is missing, already
// deleted, or in a status that cannot be deleted.
func (r *userRepo) DeleteSoft(ctx context.Context, id int64, fromStatus string) error {
	var res sql.Result
	var err error
	if fromStatus == "" {
		res, err = r.db.ExecContext(ctx,
			`UPDATE users
			 SET deleted_from_status=status, status='deleted', deleted_at=unixepoch(), restored_at=NULL, updated_at=unixepoch()
			 WHERE id=? AND deleted_at IS NULL AND status IN ('invited','active','disabled')`, id)
	} else {
		res, err = r.db.ExecContext(ctx,
			`UPDATE users
			 SET deleted_from_status=?, status='deleted', deleted_at=unixepoch(), restored_at=NULL, updated_at=unixepoch()
			 WHERE id=? AND deleted_at IS NULL AND status IN ('invited','active','disabled')`, fromStatus, id)
	}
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

// Restore clears the soft-delete marker and returns an account to status. It
// returns ErrNotFound when the account is missing or was not deleted.
func (r *userRepo) Restore(ctx context.Context, id int64, status string, disabledAt *int64) error {
	res, err := r.db.ExecContext(ctx,
		`UPDATE users
		 SET status=?, deleted_at=NULL, restored_at=unixepoch(), disabled_at=?, updated_at=unixepoch()
		 WHERE id=? AND deleted_at IS NOT NULL`, status, disabledAt, id)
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

// ListDeleted returns soft-deleted accounts ordered by most recently deleted.
// The filter's Role and Search fields are honoured; Status is ignored because
// every row is deleted.
func (r *userRepo) ListDeleted(ctx context.Context, f UserFilter) ([]User, int, error) {
	where, args := buildDeletedUserFilter(f)
	order := ` ORDER BY deleted_at DESC, id DESC`
	limit := ``
	if f.Limit > 0 {
		limit = fmt.Sprintf(" LIMIT %d OFFSET %d", f.Limit, f.Offset)
	}
	rows, err := r.db.QueryContext(ctx, userCols+` FROM users`+where+order+limit, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var list []User
	for rows.Next() {
		u, err := scanUserRows(rows)
		if err != nil {
			return nil, 0, err
		}
		list = append(list, *u)
	}
	var total int
	err = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`+where, args...).Scan(&total)
	return list, total, err
}

func (r *userRepo) CountActiveAdmins(ctx context.Context, excludeID int64) (int, error) {
	var c int
	var err error
	if excludeID != 0 {
		err = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role='admin' AND status='active' AND deleted_at IS NULL AND id != ?`, excludeID).Scan(&c)
	} else {
		err = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role='admin' AND status='active' AND deleted_at IS NULL`).Scan(&c)
	}
	return c, err
}

func (r *userRepo) CountByStatus(ctx context.Context) (map[string]int, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT status, COUNT(*) FROM users WHERE deleted_at IS NULL GROUP BY status`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := make(map[string]int)
	for rows.Next() {
		var status string
		var count int
		if err := rows.Scan(&status, &count); err != nil {
			return nil, err
		}
		m[status] = count
	}
	return m, nil
}

func (r *userRepo) ListNotifyUpdates(ctx context.Context) ([]User, error) {
	rows, err := r.db.QueryContext(ctx, userCols+` FROM users WHERE notify_updates=1 AND status='active' AND deleted_at IS NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []User
	for rows.Next() {
		u, err := scanUserRows(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *u)
	}
	return list, nil
}

func (r *userRepo) ListAdmins(ctx context.Context) ([]User, error) {
	rows, err := r.db.QueryContext(ctx, userCols+` FROM users WHERE role='admin' AND status='active' AND deleted_at IS NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []User
	for rows.Next() {
		u, err := scanUserRows(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *u)
	}
	return list, nil
}

func (r *userRepo) ListExpiring(ctx context.Context, before int64) ([]User, error) {
	rows, err := r.db.QueryContext(ctx, userCols+` FROM users
		WHERE link_expires_at IS NOT NULL AND link_expires_at <= ? AND status='active'
		  AND deleted_at IS NULL AND user_enabled=1 AND admin_blocked=0 AND notify_expiry=1`, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []User
	for rows.Next() {
		u, err := scanUserRows(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *u)
	}
	return list, nil
}

var userCols = `SELECT id, email, name, password_hash, role, status, email_verified_at, link_version, user_enabled, admin_blocked, link_expires_at, last_rotated_at, last_expiry_reminder_at, last_expiry_reminder_for, notify_updates, notify_expiry, created_at, updated_at, last_login_at, disabled_at, deleted_at, deleted_from_status, restored_at`

var userListCols = userCols + `,
	(SELECT COUNT(*) FROM download_events d WHERE d.user_id=users.id) AS download_count,
	(SELECT MAX(d.created_at) FROM download_events d WHERE d.user_id=users.id) AS last_download_at`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanUserInto(scanner rowScanner, u *User, extra ...any) error {
	var ev, le, lr, ler, lef sql.NullInt64
	var ll, da, del, restored sql.NullInt64
	var fromStatus sql.NullString
	dest := []any{
		&u.ID, &u.Email, &u.Name, &u.PasswordHash, &u.Role, &u.Status, &ev,
		&u.LinkVersion, &u.UserEnabled, &u.AdminBlocked, &le, &lr, &ler, &lef,
		&u.NotifyUpdates, &u.NotifyExpiry, &u.CreatedAt, &u.UpdatedAt, &ll, &da, &del,
		&fromStatus, &restored,
	}
	dest = append(dest, extra...)
	if err := scanner.Scan(dest...); err != nil {
		return err
	}
	u.EmailVerifiedAt = nullInt64Ptr(ev)
	u.LinkExpiresAt = nullInt64Ptr(le)
	u.LastRotatedAt = nullInt64Ptr(lr)
	u.LastExpiryReminderAt = nullInt64Ptr(ler)
	u.LastExpiryReminderFor = nullInt64Ptr(lef)
	u.LastLoginAt = nullInt64Ptr(ll)
	u.DisabledAt = nullInt64Ptr(da)
	u.DeletedAt = nullInt64Ptr(del)
	u.DeletedFromStatus = nullStringPtr(fromStatus)
	u.RestoredAt = nullInt64Ptr(restored)
	return nil
}

func scanUser(row *sql.Row) (*User, error) {
	var u User
	if err := scanUserInto(row, &u); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &u, nil
}

func scanUserRows(rows *sql.Rows) (*User, error) {
	var u User
	if err := scanUserInto(rows, &u); err != nil {
		return nil, err
	}
	return &u, nil
}

func scanUserListRows(rows *sql.Rows) (*UserListRow, error) {
	var row UserListRow
	var last sql.NullInt64
	if err := scanUserInto(rows, &row.User, &row.DownloadCount, &last); err != nil {
		return nil, err
	}
	row.LastDownloadAt = nullInt64Ptr(last)
	return &row, nil
}

func buildUserFilter(f UserFilter) (string, []any) {
	var conds []string
	var args []any
	if f.Status != "" {
		conds = append(conds, "status=?")
		args = append(args, f.Status)
	}
	if f.Role != "" {
		conds = append(conds, "role=?")
		args = append(args, f.Role)
	}
	if f.Search != "" {
		conds = append(conds, "(email LIKE ? OR name LIKE ?)")
		args = append(args, "%"+f.Search+"%", "%"+f.Search+"%")
	}
	conds = append(conds, "deleted_at IS NULL")
	return " WHERE " + strings.Join(conds, " AND "), args
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nullInt64Ptr(n sql.NullInt64) *int64 {
	if n.Valid {
		v := n.Int64
		return &v
	}
	return nil
}

func nullStringPtr(n sql.NullString) *string {
	if n.Valid {
		v := n.String
		return &v
	}
	return nil
}

func buildDeletedUserFilter(f UserFilter) (string, []any) {
	conds := []string{"deleted_at IS NOT NULL"}
	var args []any
	if f.Role != "" {
		conds = append(conds, "role=?")
		args = append(args, f.Role)
	}
	if f.Search != "" {
		conds = append(conds, "(email LIKE ? OR name LIKE ?)")
		args = append(args, "%"+f.Search+"%", "%"+f.Search+"%")
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}
