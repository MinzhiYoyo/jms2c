package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// DefaultLinkName is the display name of the default link that carries the
// v0.5 token. Migration 0009 and Users().Create use the same value.
const DefaultLinkName = "默认链接"

// MaxLinkNameLen is the hard upper bound for link names. The configured
// security.links.name_max_len (8-80) is enforced by the link service; the
// store keeps this bound so direct callers cannot write unbounded names.
const MaxLinkNameLen = 80

var (
	// ErrLinkNameInvalid marks an empty, whitespace-only, control-only or
	// over-long link name.
	ErrLinkNameInvalid = errors.New("store: invalid link name")
	// ErrLinkNameTaken marks a name that already exists for the same user
	// (case-insensitive).
	ErrLinkNameTaken = errors.New("store: link name already taken")
	// ErrLinkLimitReached marks a user at security.links.max_per_user.
	ErrLinkLimitReached = errors.New("store: link limit reached")
	// ErrLinkExpiryInvalid marks an expiry that is not in the future.
	ErrLinkExpiryInvalid = errors.New("store: link expiry must be in the future")
)

// AccountStatus is the owning account's status; queries that join users fill
// it so LinkStatus can derive the "account" state. An empty AccountStatus
// means the row was loaded without account information.
type UserLink struct {
	ID                    int64
	UserID                int64
	Name                  string
	TokenVersion          int
	UserEnabled           bool
	AdminBlocked          bool
	ExpiresAt             *int64
	IsDefault             bool
	LastUsedAt            *int64
	LastRotatedAt         *int64
	LastExpiryReminderAt  *int64
	LastExpiryReminderFor *int64
	CreatedAt             int64
	UpdatedAt             int64

	AccountStatus string
}

// LinkStatus returns ok, off, blocked, expired or account.
func (l *UserLink) LinkStatus(now int64) string {
	if l == nil {
		return "account"
	}
	return deriveLinkStatus(l.AccountStatus, l.UserEnabled, l.AdminBlocked, l.ExpiresAt, now)
}

// LinkValid reports whether the link can serve a download right now.
func (l *UserLink) LinkValid(now int64) bool { return l.LinkStatus(now) == "ok" }

func deriveLinkStatus(accountStatus string, userEnabled, adminBlocked bool, expiresAt *int64, now int64) string {
	switch {
	case accountStatus != "" && accountStatus != "active":
		return "account"
	case adminBlocked:
		return "blocked"
	case !userEnabled:
		return "off"
	case expiresAt != nil && *expiresAt <= now:
		return "expired"
	default:
		return "ok"
	}
}

// LinkView is the safe, template-facing projection of a link. It deliberately
// carries no token: web builds the URL with the Manager.
type LinkView struct {
	ID            int64
	UserID        int64
	Name          string
	Status        string
	IsDefault     bool
	TokenVersion  int
	UserEnabled   bool
	AdminBlocked  bool
	ExpiresAt     *int64
	LastUsedAt    *int64
	LastRotatedAt *int64
	CreatedAt     int64
}

// View projects a link for display.
func (l *UserLink) View(now int64) LinkView {
	if l == nil {
		return LinkView{}
	}
	return LinkView{
		ID:            l.ID,
		UserID:        l.UserID,
		Name:          l.Name,
		Status:        l.LinkStatus(now),
		IsDefault:     l.IsDefault,
		TokenVersion:  l.TokenVersion,
		UserEnabled:   l.UserEnabled,
		AdminBlocked:  l.AdminBlocked,
		ExpiresAt:     l.ExpiresAt,
		LastUsedAt:    l.LastUsedAt,
		LastRotatedAt: l.LastRotatedAt,
		CreatedAt:     l.CreatedAt,
	}
}

// UserLinkWithUser is one link plus its owning account, loaded with a single
// JOIN for the download path.
type UserLinkWithUser struct {
	Link *UserLink
	User *User
}

// LinkStatus returns the effective status including the account state.
func (j *UserLinkWithUser) LinkStatus(now int64) string {
	if j == nil || j.Link == nil {
		return "account"
	}
	status := ""
	if j.User != nil {
		status = j.User.Status
	}
	return deriveLinkStatus(status, j.Link.UserEnabled, j.Link.AdminBlocked, j.Link.ExpiresAt, now)
}

// LinkStat is one aggregated row of per-link download statistics. It is built
// from audit_logs (v0.6+), because download_events has no link column.
type LinkStat struct {
	LinkID        int64
	SuccessCount  int
	LastSuccessAt *int64
}

// UserLinkRepo is the v0.8 store API for user_links. Every method that accepts
// a userID scopes its SQL to that owner; cross-user access returns ErrNotFound.
type UserLinkRepo interface {
	// Create adds a non-default link. It returns ErrLinkLimitReached when the
	// user already has maxPerUser links, ErrLinkNameTaken on a duplicate name
	// and ErrLinkNameInvalid for an unusable name. Default links are created
	// only by migration 0009 and Users().Create.
	Create(ctx context.Context, userID int64, name string, maxPerUser int) (*UserLink, error)
	ListByUser(ctx context.Context, userID int64) ([]UserLink, error)
	GetOwned(ctx context.Context, userID, linkID int64) (*UserLink, error)
	GetDefault(ctx context.Context, userID int64) (*UserLink, error)
	// GetByIDWithUser returns the link and its owner in one JOIN. It is the
	// download-path lookup and does not filter deleted accounts.
	GetByIDWithUser(ctx context.Context, linkID int64) (*UserLinkWithUser, error)
	Rename(ctx context.Context, userID, linkID int64, name string) (*UserLink, error)
	Rotate(ctx context.Context, userID, linkID int64, now int64) (*UserLink, error)
	SetEnabled(ctx context.Context, userID, linkID int64, enabled bool) (*UserLink, error)
	SetBlocked(ctx context.Context, userID, linkID int64, blocked bool) (*UserLink, error)
	SetExpiry(ctx context.Context, userID, linkID int64, at *int64) (*UserLink, error)
	// TouchLastUsed writes last_used_at at most once per minInterval seconds.
	// A minInterval <= 0 writes on every call.
	TouchLastUsed(ctx context.Context, linkID int64, now int64, minInterval int64) error
	CountByUser(ctx context.Context, userID int64) (int, error)
	// StatsByUser aggregates successful downloads per link from audit_logs.
	StatsByUser(ctx context.Context, userID int64) ([]LinkStat, error)
}

type userLinkRepo struct {
	db   execer
	inTx func(context.Context, func(execer) error) error
}

// UserLinks returns the v0.8 link repository.
func (s *Store) UserLinks() UserLinkRepo {
	return &userLinkRepo{
		db: s.db,
		inTx: func(ctx context.Context, fn func(execer) error) error {
			return s.InTxImmediate(ctx, func(tx *Tx) error { return fn(tx.db) })
		},
	}
}

// UserLinks returns the same repository bound to an existing transaction. The
// default-link mirror writes join that transaction instead of opening a new one.
func (tx *Tx) UserLinks() UserLinkRepo {
	return &userLinkRepo{
		db:   tx.db,
		inTx: func(_ context.Context, fn func(execer) error) error { return fn(tx.db) },
	}
}

// NormalizeLinkName trims surrounding whitespace, removes control characters
// and enforces 1..maxLen runes. maxLen <= 0 uses MaxLinkNameLen.
func NormalizeLinkName(name string, maxLen int) (string, error) {
	if maxLen <= 0 {
		maxLen = MaxLinkNameLen
	}
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, name)
	cleaned = strings.TrimSpace(cleaned)
	if cleaned == "" || utf8.RuneCountInString(cleaned) > maxLen {
		return "", fmt.Errorf("%w: 名称需为 1-%d 个字符", ErrLinkNameInvalid, maxLen)
	}
	return cleaned, nil
}

func (r *userLinkRepo) Create(ctx context.Context, userID int64, name string, maxPerUser int) (*UserLink, error) {
	if maxPerUser <= 0 {
		return nil, fmt.Errorf("store: maxPerUser must be positive")
	}
	clean, err := NormalizeLinkName(name, MaxLinkNameLen)
	if err != nil {
		return nil, err
	}
	now := unixNow()
	var out *UserLink
	err = r.inTx(ctx, func(db execer) error {
		var one int
		if err := db.QueryRowContext(ctx, `SELECT 1 FROM users WHERE id=?`, userID).Scan(&one); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		count, err := countLinks(ctx, db, userID)
		if err != nil {
			return err
		}
		if count >= maxPerUser {
			return ErrLinkLimitReached
		}
		if err := linkNameTaken(ctx, db, userID, clean, 0); err != nil {
			return err
		}
		res, err := db.ExecContext(ctx, `
			INSERT INTO user_links (user_id, name, token_version, user_enabled, admin_blocked, expires_at, is_default, created_at, updated_at)
			VALUES (?, ?, 1, 1, 0, NULL, 0, ?, ?)`,
			userID, clean, now, now)
		if err != nil {
			if IsUniqueViolation(err) {
				return ErrLinkNameTaken
			}
			return err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return err
		}
		out, err = getOwnedLink(ctx, db, userID, id)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (r *userLinkRepo) ListByUser(ctx context.Context, userID int64) ([]UserLink, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT `+userLinkSelect+`, u.status
		FROM user_links AS l
		JOIN users AS u ON u.id = l.user_id
		WHERE l.user_id = ?
		ORDER BY l.is_default DESC, l.created_at ASC, l.id ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []UserLink
	for rows.Next() {
		l, err := scanUserLinkWithAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *l)
	}
	return out, rows.Err()
}

func (r *userLinkRepo) GetOwned(ctx context.Context, userID, linkID int64) (*UserLink, error) {
	return getOwnedLink(ctx, r.db, userID, linkID)
}

func (r *userLinkRepo) GetDefault(ctx context.Context, userID int64) (*UserLink, error) {
	l, err := scanUserLinkWithAccount(r.db.QueryRowContext(ctx, `
		SELECT `+userLinkSelect+`, u.status
		FROM user_links AS l
		JOIN users AS u ON u.id = l.user_id
		WHERE l.user_id = ? AND l.is_default = 1`, userID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return l, err
}

func (r *userLinkRepo) GetByIDWithUser(ctx context.Context, linkID int64) (*UserLinkWithUser, error) {
	u := &User{}
	l := &UserLink{}
	row := r.db.QueryRowContext(ctx, `
		SELECT `+userQualifiedCols+`, `+userLinkSelect+`
		FROM users AS u
		JOIN user_links AS l ON l.user_id = u.id
		WHERE l.id = ?`, linkID)
	if err := scanUserInto(row, u, userLinkScanDests(l)...); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	l.AccountStatus = u.Status
	return &UserLinkWithUser{Link: l, User: u}, nil
}

func (r *userLinkRepo) Rename(ctx context.Context, userID, linkID int64, name string) (*UserLink, error) {
	clean, err := NormalizeLinkName(name, MaxLinkNameLen)
	if err != nil {
		return nil, err
	}
	now := unixNow()
	var out *UserLink
	err = r.inTx(ctx, func(db execer) error {
		var exists int
		if err := db.QueryRowContext(ctx, `SELECT 1 FROM user_links WHERE id=? AND user_id=?`, linkID, userID).Scan(&exists); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if err := linkNameTaken(ctx, db, userID, clean, linkID); err != nil {
			return err
		}
		res, err := db.ExecContext(ctx,
			`UPDATE user_links SET name=?, updated_at=? WHERE id=? AND user_id=?`,
			clean, now, linkID, userID)
		if err != nil {
			if IsUniqueViolation(err) {
				return ErrLinkNameTaken
			}
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrNotFound
		}
		out, err = getOwnedLink(ctx, db, userID, linkID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (r *userLinkRepo) Rotate(ctx context.Context, userID, linkID int64, now int64) (*UserLink, error) {
	if now <= 0 {
		now = unixNow()
	}
	var out *UserLink
	err := r.inTx(ctx, func(db execer) error {
		link, err := getOwnedLink(ctx, db, userID, linkID)
		if err != nil {
			return err
		}
		version := link.TokenVersion + 1
		if _, err := db.ExecContext(ctx, `
			UPDATE user_links SET token_version=?, last_rotated_at=?, updated_at=?
			WHERE id=? AND user_id=?`,
			version, now, now, linkID, userID); err != nil {
			return err
		}
		if link.IsDefault {
			if err := mirrorDefaultLink(ctx, db, userID, now,
				`link_version=?, last_rotated_at=?`, version, now); err != nil {
				return err
			}
		}
		out, err = getOwnedLink(ctx, db, userID, linkID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (r *userLinkRepo) SetEnabled(ctx context.Context, userID, linkID int64, enabled bool) (*UserLink, error) {
	return r.updateFlag(ctx, userID, linkID, `user_enabled`, enabled)
}

func (r *userLinkRepo) SetBlocked(ctx context.Context, userID, linkID int64, blocked bool) (*UserLink, error) {
	return r.updateFlag(ctx, userID, linkID, `admin_blocked`, blocked)
}

func (r *userLinkRepo) updateFlag(ctx context.Context, userID, linkID int64, column string, value bool) (*UserLink, error) {
	now := unixNow()
	var out *UserLink
	err := r.inTx(ctx, func(db execer) error {
		link, err := getOwnedLink(ctx, db, userID, linkID)
		if err != nil {
			return err
		}
		res, err := db.ExecContext(ctx,
			`UPDATE user_links SET `+column+`=?, updated_at=? WHERE id=? AND user_id=?`,
			boolInt(value), now, linkID, userID)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrNotFound
		}
		if link.IsDefault {
			if err := mirrorDefaultLink(ctx, db, userID, now,
				column+`=?`, boolInt(value)); err != nil {
				return err
			}
		}
		out, err = getOwnedLink(ctx, db, userID, linkID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (r *userLinkRepo) SetExpiry(ctx context.Context, userID, linkID int64, at *int64) (*UserLink, error) {
	now := unixNow()
	if at != nil && *at <= now {
		return nil, fmt.Errorf("%w: 必须晚于当前时间", ErrLinkExpiryInvalid)
	}
	var out *UserLink
	err := r.inTx(ctx, func(db execer) error {
		link, err := getOwnedLink(ctx, db, userID, linkID)
		if err != nil {
			return err
		}
		res, err := db.ExecContext(ctx,
			`UPDATE user_links SET expires_at=?, updated_at=? WHERE id=? AND user_id=?`,
			at, now, linkID, userID)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrNotFound
		}
		if link.IsDefault {
			if err := mirrorDefaultLink(ctx, db, userID, now, `link_expires_at=?`, at); err != nil {
				return err
			}
		}
		out, err = getOwnedLink(ctx, db, userID, linkID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (r *userLinkRepo) TouchLastUsed(ctx context.Context, linkID int64, now int64, minInterval int64) error {
	if now <= 0 {
		now = unixNow()
	}
	if minInterval <= 0 {
		_, err := r.db.ExecContext(ctx,
			`UPDATE user_links SET last_used_at=? WHERE id=?`, now, linkID)
		return err
	}
	_, err := r.db.ExecContext(ctx, `
		UPDATE user_links SET last_used_at=?
		WHERE id=? AND (last_used_at IS NULL OR last_used_at <= ?)`,
		now, linkID, now-minInterval)
	return err
}

func (r *userLinkRepo) CountByUser(ctx context.Context, userID int64) (int, error) {
	return countLinks(ctx, r.db, userID)
}

func (r *userLinkRepo) StatsByUser(ctx context.Context, userID int64) ([]LinkStat, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT l.id,
		       (SELECT COUNT(*) FROM audit_logs AS a
		         WHERE a.link_id = l.id AND a.audit_type = 'download.serve' AND a.result = 'ok'),
		       (SELECT MAX(a.created_at) FROM audit_logs AS a
		         WHERE a.link_id = l.id AND a.audit_type = 'download.serve' AND a.result = 'ok')
		FROM user_links AS l
		WHERE l.user_id = ?
		ORDER BY l.is_default DESC, l.created_at ASC, l.id ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []LinkStat
	for rows.Next() {
		var stat LinkStat
		var last sql.NullInt64
		if err := rows.Scan(&stat.LinkID, &stat.SuccessCount, &last); err != nil {
			return nil, err
		}
		stat.LastSuccessAt = nullInt64Ptr(last)
		out = append(out, stat)
	}
	return out, rows.Err()
}

const userLinkSelect = `l.id, l.user_id, l.name, l.token_version, l.user_enabled, l.admin_blocked,
	l.expires_at, l.is_default, l.last_used_at, l.last_rotated_at,
	l.last_expiry_reminder_at, l.last_expiry_reminder_for, l.created_at, l.updated_at`

// userQualifiedCols mirrors userCols with a "u." prefix so it can be combined
// with user_links in one JOIN without ambiguous id columns.
const userQualifiedCols = `u.id, u.email, u.name, u.password_hash, u.role, u.status,
	u.email_verified_at, u.link_version, u.user_enabled, u.admin_blocked,
	u.link_expires_at, u.last_rotated_at, u.last_expiry_reminder_at,
	u.last_expiry_reminder_for, u.notify_updates, u.notify_expiry,
	u.created_at, u.updated_at, u.last_login_at, u.disabled_at, u.deleted_at,
	u.deleted_from_status, u.restored_at`

func userLinkScanDests(l *UserLink) []any {
	return []any{
		&l.ID, &l.UserID, &l.Name, &l.TokenVersion, &l.UserEnabled, &l.AdminBlocked,
		&l.ExpiresAt, &l.IsDefault, &l.LastUsedAt, &l.LastRotatedAt,
		&l.LastExpiryReminderAt, &l.LastExpiryReminderFor, &l.CreatedAt, &l.UpdatedAt,
	}
}

func scanUserLinkWithAccount(scanner rowScanner) (*UserLink, error) {
	var l UserLink
	dest := append(userLinkScanDests(&l), &l.AccountStatus)
	if err := scanner.Scan(dest...); err != nil {
		return nil, err
	}
	return &l, nil
}

func getOwnedLink(ctx context.Context, db execer, userID, linkID int64) (*UserLink, error) {
	l, err := scanUserLinkWithAccount(db.QueryRowContext(ctx, `
		SELECT `+userLinkSelect+`, u.status
		FROM user_links AS l
		JOIN users AS u ON u.id = l.user_id
		WHERE l.id = ? AND l.user_id = ?`, linkID, userID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return l, err
}

func countLinks(ctx context.Context, db execer, userID int64) (int, error) {
	var count int
	err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_links WHERE user_id=?`, userID).Scan(&count)
	return count, err
}

func linkNameTaken(ctx context.Context, db execer, userID int64, name string, excludeID int64) error {
	query := `SELECT 1 FROM user_links WHERE user_id=? AND name=? COLLATE NOCASE`
	args := []any{userID, name}
	if excludeID != 0 {
		query += ` AND id<>?`
		args = append(args, excludeID)
	}
	var one int
	err := db.QueryRowContext(ctx, query, args...).Scan(&one)
	switch {
	case err == nil:
		return ErrLinkNameTaken
	case errors.Is(err, sql.ErrNoRows):
		return nil
	default:
		return err
	}
}

// mirrorDefaultLink keeps the v0.5 users columns in sync with the authoritative
// default row so a rollback to v0.7 still sees the same version and state.
func mirrorDefaultLink(ctx context.Context, db execer, userID, now int64, set string, args ...any) error {
	query := `UPDATE users SET ` + set + `, updated_at=? WHERE id=?`
	args = append(args, now, userID)
	_, err := db.ExecContext(ctx, query, args...)
	return err
}
