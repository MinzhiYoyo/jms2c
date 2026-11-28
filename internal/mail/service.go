package mail

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"jms2c/internal/config"
	"jms2c/internal/secretfile"
	"jms2c/internal/store"
)

// logger is the minimal interface we need from slog.Logger.
type logger interface {
	Info(string, ...any)
	Error(string, ...any)
	Debug(string, ...any)
}

// EmailResult describes the outcome of processing one outbox entry.
type EmailResult int

const (
	// EmailSent means the email was delivered and MarkSent succeeded.
	EmailSent EmailResult = iota
	// EmailRetry is kept for source compatibility. R3 never returns it: every
	// delivery attempt is final and an administrator must resend a failed row.
	//
	// Deprecated: no code path returns EmailRetry.
	EmailRetry
	// EmailFailed means the email is failed, or its final state could not be
	// recorded.
	EmailFailed
)

// DrainStats summarizes one Drain run. Retry is kept for source compatibility
// and is always zero in R3.
type DrainStats struct {
	Sent   int
	Retry  int
	Failed int
}

// Service orchestrates email rendering, queueing and sending.
type Service struct {
	st       *store.Store
	cfg      *config.Config
	log      logger
	sender   Sender
	renderer *renderer
	mu       sync.Mutex
	wakeCh   chan struct{}
	stopCh   chan struct{}
	doneCh   chan struct{}
	started  bool
	stopped  bool
	nowFn    func() int64 // overridable for tests

	// bounceObserver receives audit-ready hard-bounce events. Audit writers are
	// owned by web/CLI; the mail worker never writes audit rows.
	bounceObserver func(BounceEvent)

	obsMu sync.RWMutex
	obs   Observer

	// suppressionFailures remembers addresses whose suppression could not be
	// persisted. They are treated as suppressed for the lifetime of this
	// process so a transient database failure cannot keep sending
	// artifact_updated mail to them.
	suppressionMu       sync.Mutex
	suppressionFailures map[string]struct{}
}

// NewService creates a mail Service. The sender kind depends on smtp.host.
func NewService(st *store.Store, cfg *config.Config, log *slog.Logger) (*Service, error) {
	sender, err := buildSender(cfg, log)
	if err != nil {
		return nil, err
	}
	svc := &Service{
		st:       st,
		cfg:      cfg,
		log:      log,
		sender:   sender,
		renderer: newRenderer(cfg),
		wakeCh:   make(chan struct{}, 1),
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
		nowFn:    nowUnix,

		suppressionFailures: make(map[string]struct{}),
	}
	return svc, nil
}

func buildSender(cfg *config.Config, log logger) (Sender, error) {
	if cfg.SMTP.Host == "" {
		return newFileSender(cfg.Data.Dir, log), nil
	}
	// Resolve SMTP password.
	pw, err := resolveSMTPPassword(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.SMTP.Username != "" && pw == "" {
		return nil, fmt.Errorf("SMTP 用户名已配置，但读取不到密码")
	}
	// Create a shallow copy of the SMTP config with the resolved password.
	// The smtpSender will read from it.
	s := newSMTPSender(&cfg.SMTP, log)
	s.password = pw
	return s, nil
}

func resolveSMTPPassword(cfg *config.Config) (string, error) {
	if cfg.SMTP.PasswordFile != "" {
		pw, err := secretfile.ReadTrimmed(cfg.ResolvePath(cfg.SMTP.PasswordFile))
		if err != nil {
			return "", fmt.Errorf("读取 SMTP 密码文件失败：%w", err)
		}
		return pw, nil
	}
	if cfg.SMTP.PasswordEnv != "" {
		return os.Getenv(cfg.SMTP.PasswordEnv), nil
	}
	return "", nil
}

// Start begins the background worker loop.
func (s *Service) Start(ctx context.Context) {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return
	}
	s.started = true
	s.mu.Unlock()
	// Recover rows left in "sending" by a previous process. The store marks
	// them failed with reason interrupted (R3), so an administrator decides
	// whether to resend them.
	if err := s.st.Emails().ResetSending(ctx, time.Now().Unix()); err != nil {
		s.log.Error("reset sending", "err", err)
	}
	go func() {
		defer close(s.doneCh)
		s.loop(ctx)
	}()
}

// Stop signals the worker to stop and waits for it to exit.
func (s *Service) Stop() {
	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()
		return
	}
	if s.stopped {
		s.mu.Unlock()
		return
	}
	s.stopped = true
	close(s.stopCh)
	s.mu.Unlock()
	<-s.doneCh
}

// Wake triggers the worker to check for new mail immediately.
func (s *Service) Wake() {
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

func (s *Service) loop(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.stopCh:
			return
		case <-ticker.C:
		case <-s.wakeCh:
		}
		// Drain queued work now. Each row is still attempted exactly once;
		// looping only avoids waiting one ticker interval per message.
		for {
			processed, err := s.processNext(ctx)
			if err != nil {
				s.log.Error("mail worker", "err", err)
				break
			}
			if !processed {
				break
			}
		}
	}
}

func (s *Service) processNext(ctx context.Context) (bool, error) {
	email, err := s.st.Emails().ClaimNext(ctx, s.nowFn())
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	s.processEmail(ctx, email, email.Attempts+1)
	return true, nil
}

// ProcessOne handles a single pending email from the outbox.
// It returns nil when no work exists or processing completes; send failures
// are persisted in the outbox and never retried automatically.
func (s *Service) ProcessOne(ctx context.Context) error {
	_, err := s.processNext(ctx)
	return err
}

// Send claims one specific pending outbox row and attempts it once. It is a
// synchronous helper for administrative flows and tests; the normal path is
// the background worker. A failed send is persisted as failed and is not
// retried. It does not send rows that are not pending.
func (s *Service) Send(ctx context.Context, id int64) error {
	if err := s.st.Emails().Claim(ctx, id); err != nil {
		return err
	}
	email, err := s.st.Emails().Get(ctx, id)
	if err != nil {
		return err
	}
	// Claim already incremented attempts, so the fetched value is the real
	// attempt number.
	s.processEmail(ctx, email, email.Attempts)
	return nil
}

// Drain processes pending emails until the outbox has no more work or the
// timeout expires. It is intended for one-shot CLI runs, not for concurrent
// servers. Each row is attempted at most once; failed rows are not retried.
func (s *Service) Drain(ctx context.Context, timeout time.Duration) (DrainStats, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var stats DrainStats
	for {
		email, err := s.st.Emails().ClaimNext(ctx, s.nowFn())
		if errors.Is(err, store.ErrNotFound) {
			return stats, nil
		}
		if err != nil {
			return stats, err
		}
		switch s.processEmail(ctx, email, email.Attempts+1) {
		case EmailSent:
			stats.Sent++
		case EmailRetry:
			stats.Retry++
		case EmailFailed:
			stats.Failed++
		}
	}
}

// processEmail renders and sends one claimed email exactly once. attempts is
// the real DB attempt number after the claim; the value before the claim is
// attempts-1 and is used when no SMTP attempt happens (suppression, rate limit,
// payload or render failure).
func (s *Service) processEmail(ctx context.Context, email *store.Email, attempts int) EmailResult {
	previousAttempts := attempts - 1
	if previousAttempts < 0 {
		previousAttempts = 0
	}
	obs := s.observer()
	template := strings.TrimSpace(email.Template)

	if !IsKnownTemplate(template) {
		reason := "template_unknown"
		if IsRetiredTemplate(template) {
			reason = "template_retired"
		}
		return s.markFailed(ctx, email, previousAttempts, reason, obs)
	}

	// Task failure notices are administrator-only. Re-check at send time so a
	// stale or forged row cannot reach a normal user after a role change.
	if template == TemplateRunFailed {
		u, err := s.st.Users().GetByEmail(ctx, normalizeEmailAddress(email.ToEmail))
		if err != nil || u == nil || u.Role != "admin" {
			return s.markFailed(ctx, email, previousAttempts, "recipient_not_admin", obs)
		}
	}

	// Rate limiting and suppression only constrain artifact_updated. Security
	// mail and run_failed are never blocked, skipped or counted by the limit.
	if template == TemplateArtifactUpdated {
		if s.suppressionFailed(email.ToEmail) {
			return s.markFailed(ctx, email, previousAttempts, SuppressedError, obs)
		}
		sup, err := s.st.Bounces().ActiveSuppression(ctx, email.ToEmail)
		if err != nil {
			s.log.Error("suppression check", "outbox_id", email.ID, "template", template, "err", err)
			// Do not send blindly; record a failure the administrator can see.
			return s.markFailed(ctx, email, previousAttempts, "suppression_check_failed", obs)
		}
		if sup != nil {
			s.log.Info("recipient suppressed", "outbox_id", email.ID, "template", template)
			return s.markFailed(ctx, email, previousAttempts, SuppressedError, obs)
		}
		if limit := s.perUserLimit(); limit > 0 {
			count, err := s.countArtifactUpdatesLastHour(ctx, s.st.Emails(), email.ToEmail, s.nowFn()-3600)
			if err != nil {
				s.log.Error("count artifact updates", "outbox_id", email.ID, "err", err)
				return s.markFailed(ctx, email, previousAttempts, "rate_check_failed", obs)
			}
			if count >= limit {
				s.log.Info("rate limit exceeded", "outbox_id", email.ID, "sent", count, "limit", limit)
				return s.markFailed(ctx, email, previousAttempts, "rate_limited", obs)
			}
		}
	}

	var payload map[string]any
	if email.PayloadJSON != "" && email.PayloadJSON != "null" {
		if err := json.Unmarshal([]byte(email.PayloadJSON), &payload); err != nil {
			return s.markFailed(ctx, email, previousAttempts, "payload_invalid", obs)
		}
	}
	msg, err := s.renderer.render(template, email.ToEmail, payload)
	if err != nil {
		s.log.Error("render mail", "outbox_id", email.ID, "template", template, "err", err)
		return s.markFailed(ctx, email, previousAttempts, "render_error", obs)
	}
	msg.OutboxID = email.ID

	// Exactly one transport attempt. Any error is final.
	detail, sendErr := s.sender.Send(ctx, msg)
	if sendErr != nil {
		cls := ClassifySMTP(sendErr)
		if cls.Suppress {
			s.recordHardBounce(ctx, email, cls)
		}
		reason := failureLastError(cls, s.sender.Kind(), sendErr)
		s.log.Info("send failed",
			"outbox_id", email.ID, "template", template,
			"kind", cls.Kind, "code", cls.Code, "category", FailureCategory(cls))
		return s.markFailed(ctx, email, attempts, reason, obs)
	}

	writeCtx := context.WithoutCancel(ctx)
	if err := s.st.Emails().MarkSent(writeCtx, email.ID, s.nowFn()); err != nil {
		s.log.Error("mark sent", "outbox_id", email.ID, "err", err)
		if obs != nil {
			obs.ObserveEmailFailed(template, "permanent")
		}
		return EmailFailed
	}
	if obs != nil {
		obs.ObserveEmailSent(template, 0)
	}
	s.log.Debug("sent", "outbox_id", email.ID, "template", template, "detail", detail)
	return EmailSent
}

// markFailed persists a failed row. It intentionally never sets a next
// attempt: R3 has no automatic retry or backoff.
func (s *Service) markFailed(ctx context.Context, email *store.Email, attempts int, reason string, obs Observer) EmailResult {
	lastError := sanitizeFailureText(reason)
	writeCtx := context.WithoutCancel(ctx)
	if err := s.st.Emails().MarkFailed(writeCtx, email.ID, attempts, lastError); err != nil {
		s.log.Error("mark failed", "outbox_id", email.ID, "template", email.Template, "err", err)
		return EmailFailed
	}
	if obs != nil {
		obs.ObserveEmailFailed(email.Template, metricFailureReason(reason))
	}
	return EmailFailed
}

func (s *Service) perUserLimit() int {
	if s.cfg == nil {
		return 0
	}
	return s.cfg.Mail.PerUserPerHour
}

// countArtifactUpdatesLastHour counts only sent artifact_updated rows. Using
// the generic sent list keeps security mail and run_failed out of the quota,
func (s *Service) countArtifactUpdatesLastHour(ctx context.Context, repo store.EmailRepo, to string, since int64) (int, error) {
	list, _, err := repo.List(ctx, store.EmailFilter{Status: "sent"})
	if err != nil {
		return 0, err
	}
	target := normalizeEmailAddress(to)
	count := 0
	for i := range list {
		e := &list[i]
		if e.Template != TemplateArtifactUpdated {
			continue
		}
		if normalizeEmailAddress(e.ToEmail) != target {
			continue
		}
		if e.SentAt != nil && *e.SentAt >= since {
			count++
		}
	}
	return count, nil
}

// Enqueue inserts an email into the outbox within the caller's transaction.
// Retired R3 templates are skipped silently. The per-user quota and hard
// bounce suppression are applied only to artifact_updated; security mail and
// run_failed are always queued.
func (s *Service) Enqueue(ctx context.Context, tx *store.Tx, to, template string, payload map[string]any, dedupe string) error {
	if !s.templateAllowed(template) {
		return nil
	}
	if !s.shouldEnqueue(ctx, tx.Emails(), tx.Bounces(), tx.Users(), to, template) {
		return nil
	}
	return s.enqueue(ctx, tx.Emails(), to, template, payload, dedupe)
}

// EnqueueDirect inserts an email outside a transaction.
func (s *Service) EnqueueDirect(ctx context.Context, to, template string, payload map[string]any, dedupe string) error {
	if !s.templateAllowed(template) {
		return nil
	}
	queued := false
	err := s.st.InTx(ctx, func(tx *store.Tx) error {
		if !s.shouldEnqueue(ctx, tx.Emails(), tx.Bounces(), tx.Users(), to, template) {
			return nil
		}
		queued = true
		return s.enqueue(ctx, tx.Emails(), to, template, payload, dedupe)
	})
	if err == nil && queued {
		s.Wake()
	}
	return err
}

// templateAllowed reports whether this template belongs to the R3 catalog.
// Retired templates are skipped; an unknown name is a programming error.
func (s *Service) templateAllowed(template string) bool {
	name := strings.TrimSpace(template)
	if IsKnownTemplate(name) {
		return true
	}
	if IsRetiredTemplate(name) {
		return true // caller is handled below by shouldEnqueue returning false
	}
	s.log.Error("unknown mail template", "template", name)
	return false
}

// shouldEnqueue applies recipient policy. Errors are logged and the mail is
// queued (except for the admin-only run_failed lookup); the worker performs
// the same checks before opening SMTP and marks a safe failure if needed.
func (s *Service) shouldEnqueue(ctx context.Context, emails store.EmailRepo, bounces store.BounceRepo, users store.UserRepo, to, template string) bool {
	name := strings.TrimSpace(template)
	if IsRetiredTemplate(name) {
		return false
	}
	switch name {
	case TemplateRunFailed:
		// Task failure notices go to the single administrator only.
		u, err := users.GetByEmail(ctx, normalizeEmailAddress(to))
		if err != nil {
			if !errors.Is(err, store.ErrNotFound) {
				s.log.Error("check run_failed recipient", "err", err)
			}
			return false
		}
		return u.Role == "admin"
	case TemplateArtifactUpdated:
		if s.suppressionFailed(to) {
			return false
		}
		sup, err := bounces.ActiveSuppression(ctx, to)
		if err != nil {
			s.log.Error("suppression check at enqueue", "err", err)
			return true
		}
		if sup != nil {
			return false
		}
		if limit := s.perUserLimit(); limit > 0 {
			count, err := s.countArtifactUpdatesLastHour(ctx, emails, to, s.nowFn()-3600)
			if err != nil {
				s.log.Error("rate limit check at enqueue", "err", err)
				return true
			}
			if count >= limit {
				return false
			}
		}
	}
	return true
}

func (s *Service) enqueue(ctx context.Context, repo store.EmailRepo, to, template string, payload map[string]any, dedupe string) error {
	now := s.nowFn()
	cleanPayload := sanitizePayload(template, payload)
	pj, err := json.Marshal(cleanPayload)
	if err != nil {
		return fmt.Errorf("marshal payload: %w", err)
	}
	var dk *string
	// Security mail never participates in dedupe.
	if dedupe != "" && !IsSecurityTemplate(template) {
		dk = &dedupe
	}
	return repo.Enqueue(ctx, &store.Email{
		ToEmail:       normalizeEmailAddress(to),
		Template:      strings.TrimSpace(template),
		PayloadJSON:   string(pj),
		DedupeKey:     dk,
		Status:        "pending",
		Attempts:      0,
		NextAttemptAt: now,
		CreatedAt:     now,
	})
}

// Configured returns true when SMTP is configured.
func (s *Service) Configured() bool { return s.sender.Configured() }

// Kind returns the sender kind: "smtp" or "file".
func (s *Service) Kind() string { return s.sender.Kind() }

// SetBounceObserver installs a callback for hard bounces and new suppressions.
// Web/CLI code that owns audit recording can use it.
func (s *Service) SetBounceObserver(fn func(BounceEvent)) {
	s.mu.Lock()
	s.bounceObserver = fn
	s.mu.Unlock()
}

func (s *Service) notifyBounce(ev BounceEvent) {
	s.mu.Lock()
	fn := s.bounceObserver
	s.mu.Unlock()
	if obs := s.observer(); obs != nil && ev.Kind != "" {
		obs.ObserveEmailBounce(string(ev.Kind))
	}
	if fn != nil {
		fn(ev)
	}
}

func (s *Service) suppressionFailed(email string) bool {
	key := normalizeEmailAddress(email)
	s.suppressionMu.Lock()
	defer s.suppressionMu.Unlock()
	_, ok := s.suppressionFailures[key]
	return ok
}

func (s *Service) rememberSuppressionFailure(email string) {
	key := normalizeEmailAddress(email)
	if key == "" {
		return
	}
	s.suppressionMu.Lock()
	s.suppressionFailures[key] = struct{}{}
	s.suppressionMu.Unlock()
}

// recordHardBounce writes the recipient suppression for a hard RCPT-stage
// failure. The suppression affects artifact_updated only; security mail and
// run_failed keep trying. A persistence failure is remembered in memory so
// this process stops queueing artifact_updated to the address.
func (s *Service) recordHardBounce(ctx context.Context, email *store.Email, cls SMTPClassification) {
	if !cls.Suppress {
		return
	}
	_, created, err := s.st.Bounces().Suppress(ctx, email.ToEmail, store.SuppressionReasonHardBounce, nil, nil)
	if err != nil {
		s.rememberSuppressionFailure(email.ToEmail)
		s.log.Error("suppress recipient",
			"outbox_id", email.ID, "template", email.Template, "kind", cls.Kind, "err", err)
		return
	}
	if created {
		if obs := s.observer(); obs != nil {
			obs.ObserveEmailSuppressed("blocked")
		}
	}
	s.notifyBounce(BounceEvent{
		Email:          email.ToEmail,
		Kind:           cls.Kind,
		Source:         BounceSourceSMTP,
		Template:       email.Template,
		OutboxID:       &email.ID,
		UserID:         email.UserID,
		SMTPCode:       cls.Code,
		EnhancedStatus: cls.EnhancedStatus,
	})
}

func nowUnix() int64 { return time.Now().Unix() }
