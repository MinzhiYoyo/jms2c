// Package maintenance runs daily cleanup and direct-link expiry reminders.
package maintenance

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"jms2c/internal/config"
	"jms2c/internal/mail"
	"jms2c/internal/store"
)

type Runner struct {
	cfg  *config.Config
	st   *store.Store
	mail *mail.Service
	log  *slog.Logger
	now  func() time.Time

	mu           sync.Mutex
	started      bool
	stopped      bool
	stopCh       chan struct{}
	doneCh       chan struct{}
	lastCleanup  string
	lastReminder string
	blobGC       func(context.Context) error
}

func New(cfg *config.Config, st *store.Store, mailSvc *mail.Service, log *slog.Logger) *Runner {
	if log == nil {
		log = slog.Default()
	}
	return &Runner{
		cfg: cfg, st: st, mail: mailSvc, log: log, now: time.Now,
		stopCh: make(chan struct{}), doneCh: make(chan struct{}),
	}
}

// SetBlobGC installs the audit blob GC callback. It runs once per daily
// cleanup, after retention deletion; Start deliberately does not run it during
// the startup cleanup. Passing nil disables GC.
func (r *Runner) SetBlobGC(fn func(context.Context) error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.blobGC = fn
}

func (r *Runner) Start(ctx context.Context) {
	r.mu.Lock()
	if r.started {
		r.mu.Unlock()
		return
	}
	r.started = true
	r.mu.Unlock()
	if err := r.cleanup(ctx, r.now()); err != nil {
		r.log.Warn("maintenance cleanup", "error", err.Error())
	}
	go func() {
		defer close(r.doneCh)
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-r.stopCh:
				return
			case now := <-ticker.C:
				r.tick(ctx, now)
			}
		}
	}()
}

func (r *Runner) Stop() {
	r.mu.Lock()
	if !r.started || r.stopped {
		r.mu.Unlock()
		return
	}
	r.stopped = true
	close(r.stopCh)
	r.mu.Unlock()
	<-r.doneCh
}

// RunOnce runs cleanup, blob GC and reminders regardless of the daily
// schedule. It is used by tests and CLI; Start does not run GC synchronously.
func (r *Runner) RunOnce(ctx context.Context) error {
	now := r.now()
	var errs []error
	if err := r.cleanup(ctx, now); err != nil {
		errs = append(errs, err)
	}
	if err := r.runBlobGC(ctx); err != nil {
		errs = append(errs, err)
	}
	if err := r.reminders(ctx, now); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (r *Runner) tick(ctx context.Context, now time.Time) {
	date := now.Format("2006-01-02")
	r.mu.Lock()
	needCleanup := r.lastCleanup != date
	needReminder := now.Hour() == r.cfg.Mail.ExpiryReminderHour && r.lastReminder != date
	if needCleanup {
		r.lastCleanup = date
	}
	if needReminder {
		r.lastReminder = date
	}
	r.mu.Unlock()
	if needCleanup {
		if err := r.cleanup(ctx, now); err != nil {
			r.log.Warn("maintenance cleanup", "error", err.Error())
		}
		if err := r.runBlobGC(ctx); err != nil {
			r.log.Warn("maintenance blob gc", "error", err.Error())
		}
	}
	if needReminder {
		if err := r.reminders(ctx, now); err != nil {
			r.log.Warn("maintenance reminders", "error", err.Error())
		}
	}
}

func (r *Runner) runBlobGC(ctx context.Context) error {
	r.mu.Lock()
	fn := r.blobGC
	r.mu.Unlock()
	if fn == nil {
		return nil
	}
	if r.cfg != nil && !r.cfg.Audit.BlobStore.GCEnabled {
		// Spec 16 §10.1: disabled GC is skipped and only logged, not audited.
		r.log.Info("blob gc skipped", "reason", "gc_enabled=false")
		return nil
	}
	return fn(ctx)
}

// retentionCounts carries the row counts written to the daily maintenance log.
type retentionCounts struct {
	NodesRemoved       int64
	Runs               int64
	AuditLogs          int64
	GeoAssignments     int64
	SentEmails         int64
	RateLimitBuckets   int64
	LoginLocks         int64
	ArtifactObjects    int64
	AuditDetailObjects int64
	QuotaUserRows      int64
	QuotaLinkRows      int64
	Bounces            int64
	Suppressions       int64
	MFAChallenges      int64
	OIDCStates         int64
	ImpersonationRows  int64
}

func (r *Runner) cleanup(ctx context.Context, now time.Time) error {
	var errs []error
	var counts retentionCounts
	idleCutoff := now.Unix() - int64(r.cfg.Security.SessionIdleMinutes)*60
	if err := r.st.Sessions().DeleteExpired(ctx, idleCutoff, now.Unix()); err != nil {
		errs = append(errs, fmt.Errorf("sessions: %w", err))
	}
	if err := r.st.Tokens().DeleteExpired(ctx, now.Unix()); err != nil {
		errs = append(errs, fmt.Errorf("tokens: %w", err))
	}
	if r.cfg.Retention.DownloadDays > 0 {
		before := now.AddDate(0, 0, -r.cfg.Retention.DownloadDays).Unix()
		if err := r.st.Downloads().DeleteOld(ctx, before); err != nil {
			errs = append(errs, fmt.Errorf("downloads: %w", err))
		}
	}

	cutoffs := store.RetentionCutoffs{Now: now.Unix()}
	if r.cfg.Retention.RunDays > 0 {
		cutoffs.RunsBefore = now.AddDate(0, 0, -r.cfg.Retention.RunDays).Unix()
	}
	if r.cfg.Retention.AuditDays > 0 {
		cutoffs.AuditLogsBefore = now.AddDate(0, 0, -r.cfg.Retention.AuditDays).Unix()
		// The legacy audit_events table predates audit_logs and still has a
		// retention rule; delete it in the same pass.
		if err := r.st.Audit().DeleteOld(ctx, cutoffs.AuditLogsBefore); err != nil {
			errs = append(errs, fmt.Errorf("audit events: %w", err))
		}
	}
	if r.cfg.Retention.NodeDays > 0 {
		cutoffs.NodesRemovedBefore = now.AddDate(0, 0, -r.cfg.Retention.NodeDays).Unix()
	}
	if r.cfg.Retention.GeoInactiveDays > 0 {
		cutoffs.GeoInactiveBefore = now.AddDate(0, 0, -r.cfg.Retention.GeoInactiveDays).Unix()
	}
	if r.cfg.Mail.OutboxRetentionDays > 0 {
		cutoffs.SentEmailsBefore = now.AddDate(0, 0, -r.cfg.Mail.OutboxRetentionDays).Unix()
	}
	if minutes := r.cfg.Security.Login.LockMinutes; minutes > 0 {
		cutoffs.LoginLockBefore = now.Add(-time.Duration(minutes) * time.Minute).Unix()
	}
	retentionResult, err := r.st.CleanupRetention(ctx, cutoffs)
	if err != nil {
		errs = append(errs, fmt.Errorf("retention: %w", err))
	}
	counts.Runs = retentionResult.Runs
	counts.AuditLogs = retentionResult.AuditLogs
	counts.NodesRemoved = retentionResult.JobNodes
	counts.GeoAssignments = retentionResult.GeoAssignments
	counts.SentEmails = retentionResult.SentEmails
	counts.RateLimitBuckets = retentionResult.RateLimitBuckets
	counts.LoginLocks = retentionResult.LoginLocks

	artifactObjects, auditObjects, objectsErr := r.cleanupObjects(ctx, now)
	if objectsErr != nil {
		errs = append(errs, objectsErr)
	}
	counts.ArtifactObjects = artifactObjects
	counts.AuditDetailObjects = auditObjects

	if r.cfg.Retention.DownloadUsageDays > 0 {
		cutoff := now.In(r.quotaLocation()).AddDate(0, 0, -r.cfg.Retention.DownloadUsageDays).Format("2006-01-02")
		counts.QuotaUserRows, counts.QuotaLinkRows = r.cleanupQuota(ctx, cutoff, &errs)
	}
	if r.cfg.Retention.EmailBounceDays > 0 {
		before := now.AddDate(0, 0, -r.cfg.Retention.EmailBounceDays).Unix()
		if n, err := r.st.Bounces().CleanupBouncesBefore(ctx, before); err != nil {
			errs = append(errs, fmt.Errorf("email bounces: %w", err))
		} else {
			counts.Bounces = n
		}
		if n, err := r.st.Bounces().CleanupSuppressionsBefore(ctx, before); err != nil {
			errs = append(errs, fmt.Errorf("email suppressions: %w", err))
		} else {
			counts.Suppressions = n
		}
	}
	if n, err := r.st.TOTP().DeleteExpiredChallenges(ctx, now.Unix()); err != nil {
		errs = append(errs, fmt.Errorf("mfa challenges: %w", err))
	} else {
		counts.MFAChallenges = n
	}
	if n, err := r.st.Identity().CleanupStates(ctx, now.Unix()); err != nil {
		errs = append(errs, fmt.Errorf("oidc states: %w", err))
	} else {
		counts.OIDCStates = n
	}
	if n, err := r.st.Impersonation().CleanupEndedBefore(ctx, now.AddDate(0, 0, -7).Unix()); err != nil {
		errs = append(errs, fmt.Errorf("impersonation sessions: %w", err))
	} else {
		counts.ImpersonationRows = n
	}
	runErr := errors.Join(errs...)
	if r.log != nil {
		r.log.Info("maintenance cleanup",
			"runs", counts.Runs,
			"audit_logs", counts.AuditLogs,
			"job_nodes_removed", counts.NodesRemoved,
			"geo_assignments", counts.GeoAssignments,
			"sent_emails", counts.SentEmails,
			"rate_limit_buckets", counts.RateLimitBuckets,
			"login_locks", counts.LoginLocks,
			"artifact_objects", counts.ArtifactObjects,
			"audit_detail_objects", counts.AuditDetailObjects,
			"error", runErr)
	}
	return runErr
}

var contentAddressedName = regexp.MustCompile(`^[0-9a-f]{64}$`)

// objectGCGrace protects an object that was written just before the database
// row committed. Tests backdate files to exercise deletion.
const objectGCGrace = time.Hour

// cleanupObjects removes content-addressed local objects that no database row
// references. Only top-level 64-hex files are candidates; temporary files,
// sidecars and pre-backfill sharded directories are left untouched.
func (r *Runner) cleanupObjects(ctx context.Context, now time.Time) (int64, int64, error) {
	if r.cfg == nil || strings.TrimSpace(r.cfg.Data.Dir) == "" {
		return 0, 0, nil
	}
	referencedArtifacts := make(map[string]struct{})
	records, err := r.st.ListArtifactVersionRecords(ctx)
	if err != nil {
		return 0, 0, fmt.Errorf("artifact objects: list versions: %w", err)
	}
	for _, rec := range records {
		backend := rec.StorageBackend
		key := rec.StorageKey
		if rec.StorageRef != nil {
			backend = rec.StorageRef.Backend
			key = rec.StorageRef.Key
		}
		if backend != "" && backend != "local" {
			continue
		}
		name := pathBase(key)
		if contentAddressedName.MatchString(name) {
			referencedArtifacts[name] = struct{}{}
		}
	}

	referencedAudit, err := r.st.AuditDetailObjectNames(ctx)
	if err != nil {
		return 0, 0, fmt.Errorf("audit detail objects: %w", err)
	}

	artifactsRemoved, err := cleanupObjectDir(filepath.Join(r.cfg.Data.Dir, "artifacts"), referencedArtifacts, now)
	if err != nil {
		return artifactsRemoved, 0, fmt.Errorf("artifact objects: %w", err)
	}
	auditRemoved, err := cleanupObjectDir(filepath.Join(r.cfg.Data.Dir, "audit-details"), referencedAudit, now)
	if err != nil {
		return artifactsRemoved, auditRemoved, fmt.Errorf("audit detail objects: %w", err)
	}
	return artifactsRemoved, auditRemoved, nil
}

// pathBase returns the final path element for both slash styles, without
// importing platform-specific path handling into the reference comparison.
func pathBase(key string) string {
	key = strings.ReplaceAll(key, `\`, "/")
	if i := strings.LastIndex(key, "/"); i >= 0 {
		return key[i+1:]
	}
	return key
}

func cleanupObjectDir(dir string, referenced map[string]struct{}, now time.Time) (int64, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	var removed int64
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := entry.Name()
		if !contentAddressedName.MatchString(name) {
			continue
		}
		if _, ok := referenced[name]; ok {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return removed, err
		}
		if now.Sub(info.ModTime()) < objectGCGrace {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return removed, err
		}
		removed++
	}
	return removed, nil
}

// cleanupQuota removes aggregate rows older than the cutoff local date. The
// cutoff uses the quota timezone so a date string never drifts by one day.
func (r *Runner) cleanupQuota(ctx context.Context, cutoff string, errs *[]error) (int64, int64) {
	result, err := r.st.Quota().CleanupBefore(ctx, cutoff)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("download usage: %w", err))
		return 0, 0
	}
	return result.UserRows, result.LinkRows
}

func (r *Runner) quotaLocation() *time.Location {
	zone := r.cfg.Download.Quota.Timezone
	if zone == "" {
		zone = r.cfg.Server.Timezone
	}
	if zone == "" {
		return time.Local
	}
	loc, err := time.LoadLocation(zone)
	if err != nil {
		return time.Local
	}
	return loc
}

func (r *Runner) reminders(ctx context.Context, now time.Time) error {
	until := now.AddDate(0, 0, r.cfg.Mail.ExpiryReminderDays)
	users, err := r.st.Users().ListExpiring(ctx, until.Unix())
	if err != nil {
		return err
	}
	loc, _ := r.cfg.Location()
	if loc == nil {
		loc = time.Local
	}
	repeat := time.Duration(r.cfg.Mail.ExpiryReminderRepeatDays) * 24 * time.Hour
	for _, u := range users {
		if u.LinkExpiresAt == nil || *u.LinkExpiresAt <= now.Unix() {
			continue
		}
		expires := *u.LinkExpiresAt
		if u.LastExpiryReminderFor != nil && *u.LastExpiryReminderFor == expires &&
			u.LastExpiryReminderAt != nil && now.Sub(time.Unix(*u.LastExpiryReminderAt, 0)) < repeat {
			continue
		}
		payload := map[string]any{
			"user_name":   u.Name,
			"expires_at":  time.Unix(expires, 0).In(loc).Format("2006-01-02 15:04"),
			"account_url": r.cfg.PublicURL("/account/link"),
		}
		dedupe := fmt.Sprintf("link_expiring:%d:%d", u.ID, expires)
		if err := r.mail.EnqueueDirect(ctx, u.Email, "link_expiring", payload, dedupe); err != nil {
			r.log.Warn("enqueue expiry reminder", "user_id", u.ID, "error", err.Error())
			continue
		}
		if err := r.st.Users().SetLastExpiryReminder(ctx, u.ID, now.Unix(), expires); err != nil {
			r.log.Warn("mark expiry reminder", "user_id", u.ID, "error", err.Error())
		}
	}
	return nil
}
