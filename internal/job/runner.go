package job

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"jms2c/internal/config"
	"jms2c/internal/geo"
	"jms2c/internal/parser"
	"jms2c/internal/store"
)

const maxFetchBytes int64 = 10 << 20 // 10 MiB

type runner struct {
	m      *Manager
	j      config.JobConfig
	runID  int64
	logBuf *strings.Builder
	maxLog int64
	logger *slog.Logger
}

func newRunner(m *Manager, j config.JobConfig, runID int64) *runner {
	return &runner{
		m:      m,
		j:      j,
		runID:  runID,
		logBuf: &strings.Builder{},
		maxLog: m.cfg.Retention.RunLogMaxBytes,
		logger: m.log.With("job", j.Name, "run_id", runID),
	}
}

func (r *runner) run(ctx context.Context, name, trigger string) runResult {
	// The admin renumber operation takes the same per-job naming lock, so a run
	// and a renumber cannot overlap inside this process
	// record explains why rather than mutating assignments concurrently.
	release, ok := geo.ProcessJobLocks.TryAcquire(r.j.Name)
	if !ok {
		err := fmt.Errorf("geo 命名锁被占用（可能有重新编号操作），本次运行未执行")
		r.logf("ERROR: %s", sanitizeLog(err.Error()))
		r.logger.Error("run skipped: geo lock busy")
		return runResult{finished: r.finishRun(ctx, false, err) == nil}
	}
	defer release()

	// Record the writing run on geo_assignments.last_run_id.
	ctx = WithGeoRunID(ctx, r.runID)

	startedAt := time.Now().Unix()
	if err := r.m.st.Runs().SetRunning(ctx, r.runID, startedAt); err != nil {
		r.logger.Error("set running failed", "err", err)
	}

	changed, err := r.doRun(ctx)
	if err != nil {
		r.logf("ERROR: %s", sanitizeLog(err.Error()))
		r.logger.Error("run failed", "err", sanitizeLog(err.Error()))
		return runResult{finished: r.finishRun(ctx, false, err) == nil}
	}
	if err := r.finishRun(ctx, changed, nil); err != nil {
		r.logger.Error("finish run failed", "err", err)
		return runResult{success: true}
	}
	return runResult{success: true, finished: true}
}

func (r *runner) doRun(ctx context.Context) (bool, error) {
	allowPrivate := r.j.Source.AllowPrivateNetworks
	client := NewHTTPClient(allowPrivate, r.j.Timeout.Duration())

	if allowPrivate {
		r.logger.Warn("allow_private_networks enabled", "job", r.j.Name)
		r.logf("WARN: allow_private_networks enabled")
	}

	// Fetch subscription (never log the URL: it may contain credentials). The
	// raw body and status metadata feed the upstream audit row.
	r.logf("fetch subscription")
	fetchStarted := time.Now()
	fetch, err := parser.FetchSubscriptionRawWith(ctx, client, r.j.Source.ServiceURL, maxFetchBytes)
	fetchDuration := time.Since(fetchStarted)
	if err != nil {
		r.auditUpstreamFetch(ctx, upstreamFetchAudit{
			JobName:    r.j.Name,
			RunID:      r.runID,
			ServiceURL: r.j.Source.ServiceURL,
			Fetch:      fetch,
			FetchErr:   err,
			Duration:   fetchDuration,
			NodeCount:  len(fetch.Nodes),
		})
		return false, fmt.Errorf("fetch subscription: %w", err)
	}
	nodes := fetch.Nodes
	r.logf("got %d nodes", len(nodes))
	if fetch.Skipped > 0 {
		r.logf("WARN: skipped %d unsupported or malformed subscription lines", fetch.Skipped)
	}
	r.auditUpstreamFetch(ctx, upstreamFetchAudit{
		JobName:    r.j.Name,
		RunID:      r.runID,
		ServiceURL: r.j.Source.ServiceURL,
		Fetch:      fetch,
		Duration:   fetchDuration,
		NodeCount:  len(fetch.Nodes),
	})

	// Optional geo country resolution and stable naming. Any failure here must
	// not fail the run: publish the upstream names instead.
	geoRenamed := false
	if enricher := r.m.geoEnricher(); enricher != nil {
		original := nodes
		geoResult, gerr := r.m.enrichGeo(ctx, r.j.Name, nodes)
		if gerr != nil {
			r.logger.Warn("geo enrichment failed, keeping original names", "err", sanitizeLog(gerr.Error()))
			r.logf("WARN: geo enrichment failed, keeping original names: %s", sanitizeLog(gerr.Error()))
		} else {
			for _, warning := range geoResult.Warnings {
				r.logf("WARN: geo: %s", sanitizeLog(warning))
			}
			if len(geoResult.Nodes) != len(nodes) {
				r.logf("WARN: geo enrichment returned %d nodes, want %d; keeping original names",
					len(geoResult.Nodes), len(nodes))
			} else {
				nodes = geoResult.Nodes
				geoRenamed = geoResult.Renamed > 0 || nodeNamesDiffer(original, nodes)
				if geoRenamed {
					r.logf("geo: renamed %d nodes", geoResult.Renamed)
				}
			}
		}
	}

	// Optional traffic (failure only warns)
	var trafficInfo string
	var trafficResetDay int
	if strings.TrimSpace(r.j.Source.TrafficURL) != "" {
		r.logf("fetch traffic")
		snapshot, terr := parser.FetchTrafficSnapshotWith(ctx, client, r.j.Source.TrafficURL, maxFetchBytes)
		if terr != nil {
			r.logger.Warn("traffic fetch failed, continuing", "err", sanitizeLog(terr.Error()))
			r.logf("WARN: traffic fetch failed: %s", sanitizeLog(terr.Error()))
		} else {
			trafficInfo = snapshot.Userinfo
			trafficResetDay = snapshot.ResetDay
			r.logf("traffic fetched")
		}
	}

	// An empty subscription fails before rule fetching and publishing so the
	// previous version and node inventory stay untouched.
	if len(nodes) == 0 {
		return false, fmt.Errorf("no nodes parsed; refusing to publish an empty configuration")
	}

	// Fetch rules. Inline mode downloads and expands every ruleset into plain
	// rules; provider mode keeps remote rulesets as rule-providers.
	rulesDir := filepath.Join(r.m.cfg.Data.Dir, "rules", r.j.Slug)
	cacheDir := filepath.Join(rulesDir, "cache")
	_ = os.MkdirAll(cacheDir, 0o700)
	mode := rulesMode(r.j.Renderer.RulesMode)
	r.logf("fetch rules")
	var rules *parser.RuleConfig
	if mode == rulesModeProvider {
		rules, err = parser.FetchRulesNeutralWith(ctx, client, r.j.Renderer.RulesEntryURL, rulesDir, cacheDir,
			int(r.j.Renderer.RulesCacheTTL.Duration().Seconds()), r.m.memCache, maxFetchBytes)
	} else {
		rules, err = parser.FetchRulesWith(ctx, client, r.j.Renderer.RulesEntryURL, rulesDir, cacheDir,
			int(r.j.Renderer.RulesCacheTTL.Duration().Seconds()), r.m.memCache, maxFetchBytes)
	}
	if err != nil {
		return false, fmt.Errorf("fetch rules: %w", err)
	}
	r.logf("rules fetched: mode=%s, %d groups, %d rule-providers, %d rules",
		mode, len(rules.Groups), len(rules.RuleProviders), len(rules.Rules))

	// Render through the configured adapter.
	yamlBytes, err := renderConfig(ctx, r.j, nodes, rules)
	if err != nil {
		return false, fmt.Errorf("render artifact: %w", err)
	}

	// Build summary
	summary := map[string]any{}
	if trafficInfo != "" {
		summary["subscription_userinfo"] = trafficInfo
	}
	if trafficResetDay > 0 {
		summary["traffic_reset_day"] = trafficResetDay
	}
	if geoRenamed {
		summary["change_reason"] = "geo_rename"
	}

	// Publish artifact
	art, err := r.m.st.Artifacts().GetBySlug(ctx, r.j.Slug)
	if err != nil {
		r.auditArtifactPublish(ctx, artifactPublishAudit{
			JobName:      r.j.Name,
			ArtifactSlug: r.j.Slug,
			RunID:        r.runID,
			PublishErr:   err,
		})
		return false, fmt.Errorf("get artifact: %w", err)
	}

	// Determine whether this is the first version ever
	prevCurrent, _ := r.m.st.Artifacts().CurrentVersion(ctx, art.ID)
	isFirst := prevCurrent == nil

	version, changed, err := r.m.art.Publish(ctx, art, yamlBytes, summary, &r.runID)
	if err != nil {
		r.auditArtifactPublish(ctx, artifactPublishAudit{
			JobName:      r.j.Name,
			ArtifactSlug: art.Slug,
			RunID:        r.runID,
			PublishErr:   err,
		})
		return false, fmt.Errorf("publish artifact: %w", err)
	}
	r.auditArtifactPublish(ctx, artifactPublishAudit{
		JobName:      r.j.Name,
		ArtifactSlug: art.Slug,
		RunID:        r.runID,
		Version:      version,
		Changed:      changed,
		Converted:    yamlBytes,
		ArtifactPath: r.artifactPath(version),
		ContentType:  r.j.ContentType,
	})
	// Publish returns after its transaction commits; record only then.
	if obs := r.m.observer(); obs != nil {
		obs.ObserveArtifactPublish(r.j.Name, changed)
	}

	if changed {
		r.logf("published new version %d, size %d", version.ID, version.Size)
		if err := r.m.art.Cleanup(ctx, art.ID); err != nil {
			r.logger.Warn("cleanup failed", "err", err)
		}
	} else {
		r.logf("hash unchanged, version %d remains current", version.ID)
	}

	// Node inventory is written after the artifact publish transaction. A
	// failure here only warns: the artifact and run result stay successful.
	inventoryStarted := time.Now()
	warnings, invErr := r.writeNodeInventory(ctx, nodes, version)
	for _, warning := range warnings {
		r.logf("WARN: node inventory: %s", sanitizeLog(warning))
	}
	if invErr != nil {
		r.logger.Warn("node inventory write failed", "err", sanitizeLog(invErr.Error()))
		r.logf("WARN: node inventory write failed: %s", sanitizeLog(invErr.Error()))
	} else {
		r.logger.Debug("node inventory written", "duration_ms", time.Since(inventoryStarted).Milliseconds())
	}

	// Notifications
	if changed && !isFirst {
		r.sendUpdateNotifications(ctx, art, version)
	}

	return changed, nil
}

func (r *runner) sendUpdateNotifications(ctx context.Context, art *store.Artifact, v *store.ArtifactVersion) {
	users, err := r.m.st.Users().ListNotifyUpdates(ctx)
	if err != nil {
		r.logger.Warn("list notify_updates users", "err", err)
	}
	admins, err := r.m.st.Users().ListAdmins(ctx)
	if err != nil {
		r.logger.Warn("list admins", "err", err)
	}

	recipients := make(map[string]*store.User)
	for i := range users {
		recipients[users[i].Email] = &users[i]
	}
	if r.m.cfg.Mail.AdminNotifyUpdates {
		for i := range admins {
			if _, ok := recipients[admins[i].Email]; !ok {
				recipients[admins[i].Email] = &admins[i]
			}
		}
	}

	now := time.Now().Unix()
	loc, _ := r.m.cfg.Location()
	updatedAt := time.Unix(now, 0)
	if loc != nil {
		updatedAt = updatedAt.In(loc)
	}
	shaShort := v.SHA256
	if len(shaShort) > 16 {
		shaShort = shaShort[:16]
	}
	downloadBase := r.m.cfg.PublicURL("/d")

	for _, u := range recipients {
		token := r.m.links.Token(u.ID, u.LinkVersion)
		downloadURL := fmt.Sprintf("%s/%s/%s", downloadBase, token, art.Slug)
		payload := map[string]any{
			"user_name":         u.Name,
			"artifact_name":     r.j.Name,
			"updated_at":        updatedAt.Format("2006-01-02 15:04:05"),
			"size":              fmt.Sprintf("%d 字节", v.Size),
			"sha256_short":      shaShort,
			"download_url":      downloadURL,
			"notifications_url": r.m.cfg.PublicURL("/account/notifications"),
		}
		dedupe := fmt.Sprintf("artifact:%s:version:%d", art.Slug, v.ID)
		if err := r.m.mailSvc.EnqueueDirect(ctx, u.Email, "artifact_updated", payload, dedupe); err != nil {
			r.logger.Warn("enqueue artifact_updated", "user_id", u.ID, "err", sanitizeLog(err.Error()))
		}
	}
}

func (r *runner) sendFailureNotification(ctx context.Context, runID int64, err error) {
	admins, aerr := r.m.st.Users().ListAdmins(ctx)
	if aerr != nil {
		r.logger.Warn("list admins for failure notification", "err", aerr)
		return
	}
	for _, a := range admins {
		payload := map[string]any{
			"job_name": r.j.Name,
			"run_id":   fmt.Sprintf("%d", runID),
			"error":    sanitizeLog(err.Error()),
			"run_url":  r.m.cfg.PublicURL(fmt.Sprintf("/admin/runs/%d", runID)),
		}
		dedupe := fmt.Sprintf("run:%d", runID)
		if qerr := r.m.mailSvc.EnqueueDirect(ctx, a.Email, "run_failed", payload, dedupe); qerr != nil {
			r.logger.Warn("enqueue run_failed", "user_id", a.ID, "err", sanitizeLog(qerr.Error()))
		}
	}
}

func (r *runner) finishRun(ctx context.Context, changed bool, runErr error) error {
	now := time.Now().Unix()
	status := "success"
	var errMsg string
	if runErr != nil {
		status = "failed"
		errMsg = sanitizeLog(runErr.Error())
		r.sendFailureNotification(ctx, r.runID, runErr)
	}
	logText := r.logBuf.String()
	if r.maxLog > 0 && int64(len(logText)) > r.maxLog {
		logText = logText[:r.maxLog]
	}
	return r.m.st.Runs().Finish(ctx, r.runID, status, changed, now, errMsg, logText)
}

func (r *runner) logf(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	r.logBuf.WriteString(line)
	r.logBuf.WriteString("\n")
}

func nodeNamesDiffer(before, after []parser.ProxyNode) bool {
	if len(before) != len(after) {
		return true
	}
	for i := range before {
		if before[i].Name != after[i].Name {
			return true
		}
	}
	return false
}

// auditUpstreamFetch writes the fetch audit row and downgrades every failure to
// a warning. Audit or blob failures must never change the run result.
func (r *runner) auditUpstreamFetch(ctx context.Context, data upstreamFetchAudit) {
	rec := r.m.auditRecorder()
	if rec == nil {
		return
	}
	if err := recordUpstreamFetch(ctx, rec, r.logger, data); err != nil {
		r.logger.Warn("upstream audit failed", "err", sanitizeLog(err.Error()))
		r.logf("WARN: upstream audit failed: %s", sanitizeLog(err.Error()))
	}
}

// auditArtifactPublish writes the publish event and downgrades every audit
// failure to a warning.
func (r *runner) auditArtifactPublish(ctx context.Context, data artifactPublishAudit) {
	rec := r.m.auditRecorder()
	if rec == nil {
		return
	}
	if err := recordArtifactPublish(ctx, rec, r.logger, data); err != nil {
		r.logger.Warn("artifact publish audit failed", "err", sanitizeLog(err.Error()))
		r.logf("WARN: artifact publish audit failed: %s", sanitizeLog(err.Error()))
	}
}

func (r *runner) artifactPath(version *store.ArtifactVersion) string {
	if version == nil || r.m.art == nil {
		return ""
	}
	return r.m.art.FilePath(version)
}
