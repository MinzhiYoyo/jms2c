package digest

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/robfig/cron/v3"
	"jms2c/internal/config"
)

// Scheduler runs the weekly digest from mail.digest.cron. It is independent of
// the upstream job scheduler and never writes a jobs entry.
type Scheduler struct {
	svc      *Service
	cfg      *config.Config
	log      *slog.Logger
	schedule cron.Schedule
	location *time.Location

	mu      sync.Mutex
	cron    *cron.Cron
	started bool
	stopped bool
}

// NewScheduler validates mail.digest.cron and returns the digest scheduler.
func NewScheduler(svc *Service, cfg *config.Config, log *slog.Logger) (*Scheduler, error) {
	if svc == nil {
		return nil, errors.New("digest: nil service")
	}
	if cfg == nil {
		return nil, errors.New("digest: nil config")
	}
	if log == nil {
		log = slog.Default()
	}
	parser := cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow)
	schedule, err := parser.Parse(cfg.Mail.Digest.Cron)
	if err != nil {
		return nil, fmt.Errorf("digest: invalid mail.digest.cron %q: %w", cfg.Mail.Digest.Cron, err)
	}
	location, err := cfg.Location()
	if err != nil || location == nil {
		location = time.UTC
	}
	return &Scheduler{
		svc:      svc,
		cfg:      cfg,
		log:      log,
		schedule: schedule,
		location: location,
	}, nil
}

// Next returns the next planned run after now.
func (s *Scheduler) Next(now time.Time) time.Time {
	if s == nil || s.schedule == nil {
		return time.Time{}
	}
	return s.schedule.Next(now.In(s.location))
}

// NextRun is an alias for Next for callers that only need the next time.
func (s *Scheduler) NextRun(now time.Time) time.Time { return s.Next(now) }

// Start performs the bounded startup catch-up and then registers the cron.
// With mail.digest.enabled=false it does nothing.
func (s *Scheduler) Start(ctx context.Context) {
	if s == nil || s.cfg == nil || !s.cfg.Mail.Digest.Enabled {
		return
	}
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return
	}
	s.started = true
	s.mu.Unlock()

	if _, err := s.Catchup(ctx, s.svc.now()); err != nil {
		s.log.Warn("digest: startup catch-up failed", "err", err)
	}

	c := cron.New(cron.WithLocation(s.location))
	if _, err := c.AddFunc(s.cfg.Mail.Digest.Cron, func() {
		s.run(ctx, s.svc.now(), "cron")
	}); err != nil {
		s.log.Error("digest: add cron failed", "cron", s.cfg.Mail.Digest.Cron, "err", err)
		return
	}

	s.mu.Lock()
	s.cron = c
	s.mu.Unlock()
	c.Start()
	s.log.Info("digest: scheduled", "cron", s.cfg.Mail.Digest.Cron, "timezone", s.location.String())

	go func() {
		<-ctx.Done()
		s.Stop()
	}()
}

// Stop stops future cron triggers. A run already in progress is not cancelled.
func (s *Scheduler) Stop() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if !s.started || s.stopped {
		s.mu.Unlock()
		return
	}
	s.stopped = true
	c := s.cron
	s.cron = nil
	s.mu.Unlock()
	if c != nil {
		<-c.Stop().Done()
	}
}

// Catchup runs the most recent planned period once when it is no older than
// mail.digest.catchup_hours and no weekly_digest row exists for that period.
// It returns true when a run was attempted.
func (s *Scheduler) Catchup(ctx context.Context, now time.Time) (bool, error) {
	if s == nil || s.cfg == nil || !s.cfg.Mail.Digest.Enabled {
		return false, nil
	}
	hours := s.cfg.Mail.Digest.CatchupHours
	if hours <= 0 {
		return false, nil
	}
	now = now.In(s.location)
	windowStart := now.Add(-time.Duration(hours) * time.Hour)
	last := s.previousRun(windowStart, now)
	if last.IsZero() {
		return false, nil
	}
	exists, err := s.svc.st.WeeklyDigestExistsForPeriod(ctx, last.Unix())
	if err != nil {
		return false, err
	}
	if exists {
		return false, nil
	}
	s.run(ctx, last, "catchup")
	return true, nil
}

// previousRun returns the latest scheduled time in [after, now], or zero.
func (s *Scheduler) previousRun(after, now time.Time) time.Time {
	if s.schedule == nil {
		return time.Time{}
	}
	next := s.schedule.Next(after.Add(-time.Second))
	if next.After(now) {
		return time.Time{}
	}
	last := next
	for {
		following := s.schedule.Next(last)
		if following.After(now) {
			return last
		}
		last = following
	}
}

func (s *Scheduler) run(ctx context.Context, periodEnd time.Time, trigger string) {
	result, err := s.svc.Run(ctx, periodEnd)
	if err != nil {
		s.log.Error("digest: run failed", "trigger", trigger, "period_end", periodEnd, "err", err)
		return
	}
	s.log.Info("digest: run complete",
		"trigger", trigger,
		"period_end", result.PeriodEnd,
		"candidates", result.Candidates,
		"enqueued", result.Enqueued,
		"skipped", result.Skipped(),
		"failed", result.Failed)
}
