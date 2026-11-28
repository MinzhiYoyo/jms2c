package digest

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"jms2c/internal/audit"
	"jms2c/internal/config"
	"jms2c/internal/mail"
	"jms2c/internal/store"
)

const (
	// TypeSystemDigestRun is the audit type written by every digest run.
	TypeSystemDigestRun = "system.digest.run"

	unsubscribeDomain    = "digest-unsub:v1"
	unsubscribeTokenV1   = "v1"
	defaultDigestTTLDays = 30
	defaultMaxArtifacts  = 3
)

var (
	// ErrInvalidUnsubscribeToken means the token is malformed or its signature
	// does not match.
	ErrInvalidUnsubscribeToken = errors.New("digest: invalid unsubscribe token")
	// ErrExpiredUnsubscribeToken means the signature is valid but expires_at is
	// in the past.
	ErrExpiredUnsubscribeToken = errors.New("digest: expired unsubscribe token")
)

// Result summarizes one weekly digest run.
type Result struct {
	PeriodStart       time.Time
	PeriodEnd         time.Time
	Candidates        int
	Enqueued          int
	SkippedEmpty      int
	SkippedSuppressed int
	SkippedDedup      int
	Failed            int
}

// Skipped returns the total number of candidates that produced no email.
func (r Result) Skipped() int {
	return r.SkippedEmpty + r.SkippedSuppressed + r.SkippedDedup
}

// Service runs the weekly digest for users who opted in.
type Service struct {
	st   *store.Store
	cfg  *config.Config
	mail *mail.Service
	log  *slog.Logger
	key  []byte
	now  func() time.Time

	auditRec *audit.Recorder
}

// New creates a digest service. It loads link.key from data.dir so unsubscribe
// links can be signed with the same secret as download links. A missing key is
// reported by Run and ValidateUnsubscribeToken instead of failing construction;
// the normal startup path has already created the key files.
func New(st *store.Store, cfg *config.Config, mailSvc *mail.Service, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	svc := &Service{st: st, cfg: cfg, mail: mailSvc, log: log, now: time.Now}
	if cfg != nil && cfg.Data.Dir != "" {
		key, err := os.ReadFile(filepath.Join(cfg.Data.Dir, "link.key"))
		switch {
		case err != nil:
			log.Warn("digest: read link key failed", "err", err)
		case len(key) != 32:
			log.Warn("digest: link key has invalid length", "bytes", len(key))
		default:
			svc.key = key
		}
	}
	return svc
}

// SetAuditRecorder installs the audit writer used for system.digest.run. Web
// startup owns recorder construction; without one Run only returns statistics.
func (s *Service) SetAuditRecorder(rec *audit.Recorder) {
	if s == nil {
		return
	}
	s.auditRec = rec
}

// Run builds and enqueues one weekly digest for the seven days ending at
// periodEnd. It never sends mail directly: each recipient becomes one
// weekly_digest outbox row.
func (s *Service) Run(ctx context.Context, periodEnd time.Time) (Result, error) {
	var result Result
	if s == nil || s.st == nil || s.cfg == nil {
		return result, errors.New("digest: service is not configured")
	}
	loc := s.location()
	periodEnd = periodEnd.In(loc)
	periodStart := periodEnd.AddDate(0, 0, -7)
	result = Result{PeriodStart: periodStart, PeriodEnd: periodEnd}

	candidates, err := s.st.DigestCandidates(ctx)
	if err != nil {
		s.writeAudit(ctx, result, err)
		return result, fmt.Errorf("digest: list candidates: %w", err)
	}
	result.Candidates = len(candidates)
	if len(candidates) > 0 && len(s.key) == 0 {
		err := errors.New("digest: link key is not loaded")
		s.writeAudit(ctx, result, err)
		return result, err
	}

	stats, err := s.st.DigestDownloadStats(ctx, periodStart.Unix(), periodEnd.Unix())
	if err != nil {
		s.writeAudit(ctx, result, err)
		return result, fmt.Errorf("digest: download stats: %w", err)
	}

	maxArtifacts := s.cfg.Mail.Digest.MaxArtifacts
	if maxArtifacts <= 0 {
		maxArtifacts = defaultMaxArtifacts
	}
	versions, err := s.st.DigestRecentVersions(ctx, periodStart.Unix(), periodEnd.Unix(), maxArtifacts)
	if err != nil {
		s.writeAudit(ctx, result, err)
		return result, fmt.Errorf("digest: recent versions: %w", err)
	}

	issuedAt := s.now().In(loc)
	for _, candidate := range candidates {
		if err := ctx.Err(); err != nil {
			result.Failed++
			break
		}
		suppressed, err := s.suppressed(ctx, candidate.Email)
		if err != nil {
			s.log.Warn("digest: suppression check failed", "user_id", candidate.ID, "err", err)
			result.Failed++
			continue
		}
		if suppressed {
			result.SkippedSuppressed++
			continue
		}

		stat := stats[candidate.ID]
		if stat.Count == 0 && len(versions) == 0 {
			result.SkippedEmpty++
			continue
		}

		dedupe := weeklyDedupeKey(periodEnd, candidate.ID)
		queued, err := s.st.WeeklyDigestQueued(ctx, dedupe)
		if err != nil {
			s.log.Warn("digest: dedupe check failed", "user_id", candidate.ID, "err", err)
			result.Failed++
			continue
		}
		if queued {
			result.SkippedDedup++
			continue
		}

		payload, err := s.buildPayload(ctx, candidate, periodStart, periodEnd, stat, versions, issuedAt)
		if err != nil {
			s.log.Warn("digest: build payload failed", "user_id", candidate.ID, "err", err)
			result.Failed++
			continue
		}
		if s.mail == nil {
			result.Failed++
			continue
		}
		if err := s.mail.EnqueueDirect(ctx, candidate.Email, "weekly_digest", payload, dedupe); err != nil {
			s.log.Warn("digest: enqueue failed", "user_id", candidate.ID, "err", err)
			result.Failed++
			continue
		}
		result.Enqueued++
	}

	s.writeAudit(ctx, result, nil)
	return result, nil
}

func (s *Service) suppressed(ctx context.Context, email string) (bool, error) {
	sup, err := s.st.Bounces().ActiveSuppression(ctx, email)
	if err != nil {
		return false, err
	}
	return sup != nil, nil
}

func (s *Service) buildPayload(ctx context.Context, candidate store.DigestCandidate, periodStart, periodEnd time.Time,
	stat store.DigestDownloadStat, versions []store.DigestRecentVersion, now time.Time) (map[string]any, error) {
	if len(s.key) == 0 {
		return nil, errors.New("digest: link key is not loaded")
	}
	ttlDays := s.cfg.Mail.Digest.UnsubscribeTTLDays
	if ttlDays <= 0 {
		ttlDays = defaultDigestTTLDays
	}
	expiresAt := now.Add(time.Duration(ttlDays) * 24 * time.Hour).Unix()
	token := s.signUnsubscribeToken(candidate.ID, expiresAt)
	unsubscribeURL := s.cfg.PublicURL("/account/digest/unsubscribe") + "?token=" + url.QueryEscape(token)

	versionRows := make([]map[string]any, 0, len(versions))
	for _, version := range versions {
		versionRows = append(versionRows, map[string]any{
			"name":         version.Slug,
			"time":         time.Unix(version.CreatedAt, 0).In(periodEnd.Location()).Format("2006-01-02 15:04"),
			"sha256_short": shortSHA256(version.SHA256),
		})
	}

	name := strings.TrimSpace(candidate.Name)
	if name == "" {
		name = candidate.Email
	}
	payload := map[string]any{
		"user_name":       name,
		"period_start":    periodStart.Format("2006-01-02"),
		"period_end":      periodEnd.Format("2006-01-02"),
		"download_count":  stat.Count,
		"traffic":         formatTraffic(stat.Bytes),
		"versions":        versionRows,
		"link_status":     linkStatus(candidate, now.Unix()),
		"settings_url":    s.cfg.PublicURL("/account/settings"),
		"unsubscribe_url": unsubscribeURL,
	}
	if quota := s.todayQuota(ctx, candidate.ID, now); quota != "" {
		payload["today_quota"] = quota
	}
	return payload, nil
}

func (s *Service) todayQuota(ctx context.Context, userID int64, now time.Time) string {
	quota := s.cfg.Download.Quota
	if quota.DailyCount <= 0 && quota.DailyBytes <= 0 && quota.LinkDailyCount <= 0 && quota.LinkDailyBytes <= 0 {
		return ""
	}
	day := now.Format("2006-01-02")
	usage, err := s.st.Quota().Usage(ctx, userID, 0, day)
	if err != nil {
		s.log.Warn("digest: quota usage failed", "user_id", userID, "err", err)
		return ""
	}
	parts := make([]string, 0, 2)
	if quota.DailyCount > 0 {
		parts = append(parts, fmt.Sprintf("%d/%d 次", usage.User.Requests, quota.DailyCount))
	}
	if quota.DailyBytes > 0 {
		parts = append(parts, fmt.Sprintf("%s/%s", formatTraffic(usage.User.Bytes), formatTraffic(quota.DailyBytes)))
	}
	return strings.Join(parts, "，")
}

func (s *Service) location() *time.Location {
	if s.cfg != nil {
		if loc, err := s.cfg.Location(); err == nil && loc != nil {
			return loc
		}
	}
	return time.UTC
}

func (s *Service) writeAudit(ctx context.Context, result Result, runErr error) {
	if s == nil || s.auditRec == nil {
		return
	}
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()

	entry := audit.NewEntry(nil, "", "", "")
	entry.SetType(TypeSystemDigestRun).
		SetSource("system").
		SetActor(nil, "system", "", "").
		SetTarget("digest", result.PeriodEnd.UTC().Format(time.RFC3339), "weekly").
		SetBusiness("period_start", result.PeriodStart.Unix()).
		SetBusiness("period_end", result.PeriodEnd.Unix()).
		SetBusiness("candidates", result.Candidates).
		SetBusiness("enqueued", result.Enqueued).
		SetBusiness("skipped", result.Skipped()).
		SetBusiness("skipped_empty", result.SkippedEmpty).
		SetBusiness("skipped_suppressed", result.SkippedSuppressed).
		SetBusiness("skipped_dedupe", result.SkippedDedup).
		SetBusiness("failed", result.Failed)
	if runErr != nil {
		entry.SetResult(audit.ResultFailed).SetReason("run_failed").SetError(runErr)
	} else if result.Failed > 0 {
		entry.SetResult(audit.ResultFailed).SetReason("partial_failure")
	}
	if err := s.auditRec.WriteEntry(auditCtx, entry); err != nil {
		s.log.Warn("digest: audit write failed", "err", err)
	}
}

// ValidateUnsubscribeToken verifies a capability token and returns its user.
// Signatures are compared in constant time; expired tokens return
// ErrExpiredUnsubscribeToken.
func (s *Service) ValidateUnsubscribeToken(token string, now time.Time) (int64, error) {
	if s == nil || len(s.key) == 0 {
		return 0, ErrInvalidUnsubscribeToken
	}
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) == 4 && parts[0] == unsubscribeTokenV1 {
		parts = parts[1:]
	}
	if len(parts) != 3 {
		return 0, ErrInvalidUnsubscribeToken
	}
	userID, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || userID <= 0 || strconv.FormatInt(userID, 10) != parts[0] {
		return 0, ErrInvalidUnsubscribeToken
	}
	expiresAt, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || expiresAt <= 0 || strconv.FormatInt(expiresAt, 10) != parts[1] {
		return 0, ErrInvalidUnsubscribeToken
	}
	expected := s.signature(userID, expiresAt)
	if !hmac.Equal([]byte(parts[2]), []byte(expected)) {
		return 0, ErrInvalidUnsubscribeToken
	}
	if !now.Before(time.Unix(expiresAt, 0)) {
		return 0, ErrExpiredUnsubscribeToken
	}
	return userID, nil
}

// Unsubscribe turns off only the weekly digest. Repeating it is a no-op and
// pending weekly rows for the address are marked failed with reason
// "unsubscribed" so a later worker does not deliver them.
func (s *Service) Unsubscribe(ctx context.Context, userID int64) error {
	if s == nil || s.st == nil {
		return errors.New("digest: service is not configured")
	}
	if userID <= 0 {
		return ErrInvalidUnsubscribeToken
	}
	if err := s.st.SetWeeklyDigest(ctx, userID, false); err != nil {
		return err
	}
	if err := s.CancelPendingWeekly(ctx, userID); err != nil {
		s.log.Warn("digest: fail pending weekly mail", "user_id", userID, "err", err)
	}
	return nil
}

// CancelPendingWeekly marks queued weekly digest rows for one user as failed
// with reason "unsubscribed". Settings handlers can call it when a user turns
// the weekly switch off without using the unsubscribe link. It is idempotent
// and does not change any switch.
func (s *Service) CancelPendingWeekly(ctx context.Context, userID int64) error {
	if s == nil || s.st == nil {
		return errors.New("digest: service is not configured")
	}
	if userID <= 0 {
		return ErrInvalidUnsubscribeToken
	}
	user, err := s.st.Users().GetByID(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}
	_, err = s.st.FailPendingWeeklyDigest(ctx, user.Email, userID, "unsubscribed")
	return err
}

func (s *Service) signUnsubscribeToken(userID, expiresAt int64) string {
	return fmt.Sprintf("%s.%d.%d.%s", unsubscribeTokenV1, userID, expiresAt,
		s.signature(userID, expiresAt))
}

func (s *Service) signature(userID, expiresAt int64) string {
	mac := hmac.New(sha256.New, s.key)
	fmt.Fprintf(mac, "%s:%d:%d", unsubscribeDomain, userID, expiresAt)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func weeklyDedupeKey(periodEnd time.Time, userID int64) string {
	return fmt.Sprintf("weekly:%d:%d", periodEnd.Unix(), userID)
}

func shortSHA256(sha string) string {
	if len(sha) > 8 {
		return sha[:8]
	}
	return sha
}

func formatTraffic(bytes int64) string {
	if bytes < 0 {
		bytes = 0
	}
	switch {
	case bytes < 1<<10:
		return fmt.Sprintf("%d B", bytes)
	case bytes < 1<<20:
		return fmt.Sprintf("%.1f KiB", float64(bytes)/(1<<10))
	case bytes < 1<<30:
		return fmt.Sprintf("%.1f MiB", float64(bytes)/(1<<20))
	default:
		return fmt.Sprintf("%.1f GiB", float64(bytes)/(1<<30))
	}
}

func linkStatus(candidate store.DigestCandidate, now int64) string {
	user := &store.User{
		Status:        "active",
		UserEnabled:   candidate.UserEnabled,
		AdminBlocked:  candidate.AdminBlocked,
		LinkExpiresAt: candidate.LinkExpiresAt,
	}
	switch user.LinkStatus(now) {
	case "ok":
		return "正常"
	case "blocked":
		return "已封禁"
	case "expired":
		return "已过期"
	default:
		return "已关闭"
	}
}
