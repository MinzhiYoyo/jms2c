// Package quota enforces per-user and per-link daily download limits
// this package owns the local day boundary, Retry-After, administrator
// exemption and the no-op behaviour when all four limits are zero.
package quota

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"jms2c/internal/config"
	"jms2c/internal/store"
)

// DefaultTimezone mirrors config.Default().Server.Timezone and is used only
// when both download.quota.timezone and server.timezone are empty.
const DefaultTimezone = "Asia/Shanghai"

// Config is the resolved quota policy. Zero limits mean unlimited; all four
// being zero disables quota enforcement entirely.
type Config struct {
	DailyCount     int64
	DailyBytes     int64
	LinkDailyCount int64
	LinkDailyBytes int64
	Timezone       string
	ExemptAdmins   bool
}

// Service is the download-path entry point for quotas. It never judges the
// caller's role: the web layer decides whether to skip Reserve for an exempt
// administrator via AdminExempt.
type Service struct {
	repo store.QuotaRepo
	cfg  Config
	loc  *time.Location
	now  func() time.Time
}

// New resolves the configured timezone (quota.timezone, falling back to
// server.timezone) and wires the store repository. An invalid timezone is
// returned as an error rather than silently using UTC.
func New(cfg config.DownloadQuotaConfig, serverTimezone string, repo store.QuotaRepo) (*Service, error) {
	tz := cfg.Timezone
	if tz == "" {
		tz = serverTimezone
	}
	if tz == "" {
		tz = DefaultTimezone
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return nil, fmt.Errorf("quota: load timezone %q: %w", tz, err)
	}
	resolved := Config{
		DailyCount:     int64(cfg.DailyCount),
		DailyBytes:     cfg.DailyBytes,
		LinkDailyCount: int64(cfg.LinkDailyCount),
		LinkDailyBytes: cfg.LinkDailyBytes,
		Timezone:       tz,
		ExemptAdmins:   cfg.ExemptAdmins,
	}
	return &Service{
		repo: repo,
		cfg:  resolved,
		loc:  loc,
		now:  time.Now,
	}, nil
}

// Config returns the effective policy including the resolved timezone.
func (s *Service) Config() Config { return s.cfg }

// Limits returns the four limits in the form the store expects.
func (s *Service) Limits() store.QuotaLimits {
	if s == nil {
		return store.QuotaLimits{}
	}
	return store.QuotaLimits{
		DailyCount:     s.cfg.DailyCount,
		DailyBytes:     s.cfg.DailyBytes,
		LinkDailyCount: s.cfg.LinkDailyCount,
		LinkDailyBytes: s.cfg.LinkDailyBytes,
	}
}

// Enabled reports whether at least one limit is active. When false, Reserve
// and Reconcile perform no reads or writes.
func (s *Service) Enabled() bool {
	return s != nil && s.Limits().Enabled()
}

// AdminExempt reports whether an administrator should skip checking and
// counting. The caller must still enforce Enabled().
func (s *Service) AdminExempt(user *store.User) bool {
	return s != nil && s.cfg.ExemptAdmins && user != nil && user.IsAdmin()
}

// Day returns the local date (YYYY-MM-DD) for now in the quota timezone.
func (s *Service) Day(now time.Time) string {
	return now.In(s.location()).Format("2006-01-02")
}

// RetryAfter returns whole seconds until the next local midnight, clamped to
// calendar date rather than adding 24 hours so DST transitions stay correct.
func (s *Service) RetryAfter(now time.Time) int {
	seconds := int(math.Ceil(s.ResetAt(now).Sub(now).Seconds()))
	if seconds < 60 {
		return 60
	}
	if seconds > 86400 {
		return 86400
	}
	return seconds
}

// ResetAt returns the next local midnight in the quota timezone.
func (s *Service) ResetAt(now time.Time) time.Time {
	local := now.In(s.location())
	return time.Date(local.Year(), local.Month(), local.Day()+1, 0, 0, 0, 0, s.location())
}

// Reserve checks and reserves one request plus reserveBytes for the current
// local day. Callers pass reserveBytes=0 for a 304, the artifact size for a
// 200 and the range length for a 206. A denied reservation returns
// *store.QuotaDenied with ResetsAt filled; database errors are returned
// unchanged so the web layer can fail closed with 503.
func (s *Service) Reserve(ctx context.Context, userID, linkID, reserveBytes int64) (store.QuotaReservation, error) {
	if !s.Enabled() {
		return store.QuotaReservation{}, nil
	}
	if s.repo == nil {
		return store.QuotaReservation{}, errors.New("quota: repository is nil")
	}
	now := s.now()
	reservation, err := s.repo.Reserve(ctx, userID, linkID, s.Day(now), s.Limits(), reserveBytes)
	if err != nil {
		var denied *store.QuotaDenied
		if errors.As(err, &denied) {
			denied.ResetsAt = s.ResetAt(now)
		}
		return store.QuotaReservation{}, err
	}
	return reservation, nil
}

// Reconcile corrects the reserved byte count after the response finished. It
// must be called once per successful reservation. A zero reservation (disabled
// quota or skipped check) is a no-op. The caller should log
// store.ErrQuotaOverrun when it is returned; the byte correction is still
// committed.
func (s *Service) Reconcile(ctx context.Context, reservation store.QuotaReservation, actualBytes int64) error {
	if !s.Enabled() || reservation.Day == "" {
		return nil
	}
	if s.repo == nil {
		return errors.New("quota: repository is nil")
	}
	return s.repo.Reconcile(ctx, reservation, actualBytes)
}

// Usage returns today's aggregates for a user and optional link. An empty day
// means the current local day. The admin user page uses the User aggregate;
// the Link aggregate is available for troubleshooting.
func (s *Service) Usage(ctx context.Context, userID, linkID int64, day string) (store.QuotaUsage, error) {
	if s.repo == nil {
		return store.QuotaUsage{}, errors.New("quota: repository is nil")
	}
	if day == "" {
		day = s.Day(s.now())
	}
	return s.repo.Usage(ctx, userID, linkID, day)
}

// Today returns today's usage using the current local day.
func (s *Service) Today(ctx context.Context, userID, linkID int64) (store.QuotaUsage, error) {
	return s.Usage(ctx, userID, linkID, "")
}

func (s *Service) location() *time.Location {
	if s != nil && s.loc != nil {
		return s.loc
	}
	return time.UTC
}
