package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Quota scope names recorded in audit detail and metrics labels
const (
	QuotaScopeUser = "user"
	QuotaScopeLink = "link"
)

// ErrQuotaOverrun is returned by Reconcile when the delivered byte count is
// larger than the reserved amount. The correction has already been committed;
// callers should log it as an inconsistency between the response headers and
// what was actually written.
var ErrQuotaOverrun = errors.New("quota: actual bytes exceeded reservation")

// DailyUsage is one aggregate row from download_usage_daily or
// download_usage_link_daily. Day is a local date string (YYYY-MM-DD), not a
// UTC date. LinkID is zero for user-level usage.
type DailyUsage struct {
	UserID   int64
	LinkID   int64
	Day      string
	Requests int64
	Bytes    int64
}

// QuotaUsage pairs the user aggregate with the optional per-link aggregate.
// A missing row yields the zero Requests/Bytes values.
type QuotaUsage struct {
	User DailyUsage
	Link DailyUsage
}

// QuotaLimits are the four configured daily limits. Zero means unlimited for
// that dimension. Link enforcement is active when either link limit is
// positive.
type QuotaLimits struct {
	DailyCount     int64
	DailyBytes     int64
	LinkDailyCount int64
	LinkDailyBytes int64
}

// Enabled reports whether any dimension has a limit.
func (l QuotaLimits) Enabled() bool {
	return l.DailyCount > 0 || l.DailyBytes > 0 || l.LinkDailyCount > 0 || l.LinkDailyBytes > 0
}

// LinkEnabled reports whether per-link usage must be checked and recorded.
func (l QuotaLimits) LinkEnabled() bool {
	return l.LinkDailyCount > 0 || l.LinkDailyBytes > 0
}

// QuotaDenied describes the limit that rejected a reservation. ResetsAt is
// filled by the quota service, which owns the configured timezone; the store
// leaves it zero.
type QuotaDenied struct {
	Scope        string
	LimitCount   int64
	LimitBytes   int64
	UsedRequests int64
	UsedBytes    int64
	ResetsAt     time.Time
}

func (d *QuotaDenied) Error() string {
	if d == nil {
		return "quota denied"
	}
	return fmt.Sprintf("quota denied: scope=%s limit_count=%d limit_bytes=%d used_requests=%d used_bytes=%d",
		d.Scope, d.LimitCount, d.LimitBytes, d.UsedRequests, d.UsedBytes)
}

// QuotaReservation identifies the aggregate rows a successful Reserve wrote.
// Reconcile uses it to apply the difference between the reserved and the
// actual byte count. LinkTracked is false when per-link limits are disabled.
type QuotaReservation struct {
	UserID       int64
	LinkID       int64
	Day          string
	ReserveBytes int64
	LinkTracked  bool
}

// QuotaCleanupResult reports how many rows CleanupBefore removed from each
// aggregate table so the daily retention audit can include both counts.
type QuotaCleanupResult struct {
	UserRows int64
	LinkRows int64
}

// QuotaRepo is the v0.9 store API for daily download usage. Reserve and
// Reconcile run in BEGIN IMMEDIATE when obtained from Store, so concurrent
type QuotaRepo interface {
	// Reserve checks the current usage and adds one request plus reserveBytes
	// atomically. A limit breach returns *QuotaDenied and writes no increment.
	// Zero limits are unlimited. A linkID <= 0 disables link tracking; callers
	// on the download path must pass the validated link ID.
	Reserve(ctx context.Context, userID, linkID int64, day string, limits QuotaLimits, reserveBytes int64) (QuotaReservation, error)
	// Reconcile corrects the reserved byte count to actualBytes. It must be
	// called once per successful reservation. A negative difference is
	// subtracted; a positive difference is added and reported as
	// ErrQuotaOverrun after the correction commits.
	Reconcile(ctx context.Context, reservation QuotaReservation, actualBytes int64) error
	// Usage reads the user aggregate and, when linkID > 0, the link aggregate.
	// Missing rows are returned as zero values.
	Usage(ctx context.Context, userID, linkID int64, day string) (QuotaUsage, error)
	// CleanupBefore deletes rows whose day is lexically before the given local
	// date and reports both row counts.
	CleanupBefore(ctx context.Context, day string) (QuotaCleanupResult, error)
}

type quotaRepo struct {
	db   execer
	inTx func(context.Context, func(execer) error) error
}

var _ QuotaRepo = (*quotaRepo)(nil)

// Quota returns the download quota repository. Mutating methods open their own
// BEGIN IMMEDIATE transaction so reads and writes are serialized.
func (s *Store) Quota() QuotaRepo {
	return &quotaRepo{
		db: s.db,
		inTx: func(ctx context.Context, fn func(execer) error) error {
			return s.InTxImmediate(ctx, func(tx *Tx) error { return fn(tx.db) })
		},
	}
}

// Quota returns the repository bound to an existing transaction. It joins the
// caller's transaction instead of opening a new one.
func (tx *Tx) Quota() QuotaRepo {
	return &quotaRepo{
		db:   tx.db,
		inTx: func(_ context.Context, fn func(execer) error) error { return fn(tx.db) },
	}
}

func (r *quotaRepo) Reserve(ctx context.Context, userID, linkID int64, day string, limits QuotaLimits, reserveBytes int64) (QuotaReservation, error) {
	if userID <= 0 {
		return QuotaReservation{}, fmt.Errorf("quota: invalid user id %d", userID)
	}
	if day == "" {
		return QuotaReservation{}, errors.New("quota: empty day")
	}
	if reserveBytes < 0 {
		return QuotaReservation{}, fmt.Errorf("quota: negative reserve bytes %d", reserveBytes)
	}

	linkTracked := linkID > 0 && limits.LinkEnabled()
	var reservation QuotaReservation
	err := r.inTx(ctx, func(db execer) error {
		var err error
		reservation, err = reserveQuota(ctx, db, userID, linkID, day, limits, reserveBytes, linkTracked)
		return err
	})
	if err != nil {
		return QuotaReservation{}, err
	}
	return reservation, nil
}

func reserveQuota(ctx context.Context, db execer, userID, linkID int64, day string, limits QuotaLimits, reserveBytes int64, linkTracked bool) (QuotaReservation, error) {
	userUsage := DailyUsage{UserID: userID, Day: day}
	err := db.QueryRowContext(ctx,
		`SELECT requests, bytes FROM download_usage_daily WHERE user_id = ? AND day = ?`,
		userID, day).Scan(&userUsage.Requests, &userUsage.Bytes)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return QuotaReservation{}, err
	}

	if exceedsLimit(userUsage.Requests, 1, limits.DailyCount) {
		return QuotaReservation{}, &QuotaDenied{
			Scope:        QuotaScopeUser,
			LimitCount:   limits.DailyCount,
			LimitBytes:   limits.DailyBytes,
			UsedRequests: userUsage.Requests,
			UsedBytes:    userUsage.Bytes,
		}
	}
	if exceedsLimit(userUsage.Bytes, reserveBytes, limits.DailyBytes) {
		return QuotaReservation{}, &QuotaDenied{
			Scope:        QuotaScopeUser,
			LimitCount:   limits.DailyCount,
			LimitBytes:   limits.DailyBytes,
			UsedRequests: userUsage.Requests,
			UsedBytes:    userUsage.Bytes,
		}
	}

	var linkUsage DailyUsage
	if linkTracked {
		linkUsage = DailyUsage{UserID: userID, LinkID: linkID, Day: day}
		err = db.QueryRowContext(ctx,
			`SELECT requests, bytes FROM download_usage_link_daily WHERE link_id = ? AND day = ?`,
			linkID, day).Scan(&linkUsage.Requests, &linkUsage.Bytes)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return QuotaReservation{}, err
		}
		if exceedsLimit(linkUsage.Requests, 1, limits.LinkDailyCount) {
			return QuotaReservation{}, &QuotaDenied{
				Scope:        QuotaScopeLink,
				LimitCount:   limits.LinkDailyCount,
				LimitBytes:   limits.LinkDailyBytes,
				UsedRequests: linkUsage.Requests,
				UsedBytes:    linkUsage.Bytes,
			}
		}
		if exceedsLimit(linkUsage.Bytes, reserveBytes, limits.LinkDailyBytes) {
			return QuotaReservation{}, &QuotaDenied{
				Scope:        QuotaScopeLink,
				LimitCount:   limits.LinkDailyCount,
				LimitBytes:   limits.LinkDailyBytes,
				UsedRequests: linkUsage.Requests,
				UsedBytes:    linkUsage.Bytes,
			}
		}
	}

	now := unixNow()
	if _, err := db.ExecContext(ctx,
		`INSERT INTO download_usage_daily (user_id, day, requests, bytes, updated_at)
		 VALUES (?, ?, 1, ?, ?)
		 ON CONFLICT(user_id, day) DO UPDATE SET
		     requests = requests + 1,
		     bytes = bytes + excluded.bytes,
		     updated_at = excluded.updated_at`,
		userID, day, reserveBytes, now); err != nil {
		return QuotaReservation{}, err
	}

	if linkTracked {
		if _, err := db.ExecContext(ctx,
			`INSERT INTO download_usage_link_daily (link_id, user_id, day, requests, bytes, updated_at)
			 VALUES (?, ?, ?, 1, ?, ?)
			 ON CONFLICT(link_id, day) DO UPDATE SET
			     user_id = excluded.user_id,
			     requests = requests + 1,
			     bytes = bytes + excluded.bytes,
			     updated_at = excluded.updated_at`,
			linkID, userID, day, reserveBytes, now); err != nil {
			return QuotaReservation{}, err
		}
	}

	return QuotaReservation{
		UserID:       userID,
		LinkID:       linkID,
		Day:          day,
		ReserveBytes: reserveBytes,
		LinkTracked:  linkTracked,
	}, nil
}

// exceedsLimit implements used + add > limit without overflowing int64. All
// values are non-negative; limit <= 0 means unlimited.
func exceedsLimit(used, add, limit int64) bool {
	if limit <= 0 {
		return false
	}
	if used > limit {
		return true
	}
	return add > limit-used
}

func (r *quotaRepo) Reconcile(ctx context.Context, reservation QuotaReservation, actualBytes int64) error {
	if reservation.UserID <= 0 || reservation.Day == "" {
		return errors.New("quota: invalid reservation")
	}
	if actualBytes < 0 {
		actualBytes = 0
	}
	delta := actualBytes - reservation.ReserveBytes
	if delta == 0 {
		return nil
	}
	overrun := delta > 0

	err := r.inTx(ctx, func(db execer) error {
		now := unixNow()
		if delta < 0 {
			remove := -delta
			if _, err := db.ExecContext(ctx,
				`UPDATE download_usage_daily
				 SET bytes = CASE WHEN bytes >= ? THEN bytes - ? ELSE 0 END,
				     updated_at = ?
				 WHERE user_id = ? AND day = ?`,
				remove, remove, now, reservation.UserID, reservation.Day); err != nil {
				return err
			}
			if reservation.LinkTracked && reservation.LinkID > 0 {
				if _, err := db.ExecContext(ctx,
					`UPDATE download_usage_link_daily
					 SET bytes = CASE WHEN bytes >= ? THEN bytes - ? ELSE 0 END,
					     updated_at = ?
					 WHERE link_id = ? AND day = ?`,
					remove, remove, now, reservation.LinkID, reservation.Day); err != nil {
					return err
				}
			}
			return nil
		}

		if _, err := db.ExecContext(ctx,
			`UPDATE download_usage_daily SET bytes = bytes + ?, updated_at = ?
			 WHERE user_id = ? AND day = ?`,
			delta, now, reservation.UserID, reservation.Day); err != nil {
			return err
		}
		if reservation.LinkTracked && reservation.LinkID > 0 {
			if _, err := db.ExecContext(ctx,
				`UPDATE download_usage_link_daily SET bytes = bytes + ?, updated_at = ?
				 WHERE link_id = ? AND day = ?`,
				delta, now, reservation.LinkID, reservation.Day); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if overrun {
		return fmt.Errorf("%w: reserved %d, actual %d", ErrQuotaOverrun, reservation.ReserveBytes, actualBytes)
	}
	return nil
}

func (r *quotaRepo) Usage(ctx context.Context, userID, linkID int64, day string) (QuotaUsage, error) {
	usage := QuotaUsage{
		User: DailyUsage{UserID: userID, Day: day},
		Link: DailyUsage{UserID: userID, LinkID: linkID, Day: day},
	}
	err := r.db.QueryRowContext(ctx,
		`SELECT requests, bytes FROM download_usage_daily WHERE user_id = ? AND day = ?`,
		userID, day).Scan(&usage.User.Requests, &usage.User.Bytes)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return QuotaUsage{}, err
	}
	if linkID <= 0 {
		return usage, nil
	}
	err = r.db.QueryRowContext(ctx,
		`SELECT requests, bytes FROM download_usage_link_daily WHERE link_id = ? AND day = ?`,
		linkID, day).Scan(&usage.Link.Requests, &usage.Link.Bytes)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return QuotaUsage{}, err
	}
	return usage, nil
}

func (r *quotaRepo) CleanupBefore(ctx context.Context, day string) (QuotaCleanupResult, error) {
	if day == "" {
		return QuotaCleanupResult{}, errors.New("quota: empty cleanup day")
	}
	var result QuotaCleanupResult
	err := r.inTx(ctx, func(db execer) error {
		res, err := db.ExecContext(ctx, `DELETE FROM download_usage_daily WHERE day < ?`, day)
		if err != nil {
			return err
		}
		result.UserRows, err = res.RowsAffected()
		if err != nil {
			return err
		}
		res, err = db.ExecContext(ctx, `DELETE FROM download_usage_link_daily WHERE day < ?`, day)
		if err != nil {
			return err
		}
		result.LinkRows, err = res.RowsAffected()
		return err
	})
	if err != nil {
		return QuotaCleanupResult{}, err
	}
	return result, nil
}
