package job

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/robfig/cron/v3"
	"jms2c/internal/artifact"
	"jms2c/internal/audit"
	"jms2c/internal/cache"
	"jms2c/internal/config"
	"jms2c/internal/link"
	"jms2c/internal/mail"
	"jms2c/internal/parser"
	"jms2c/internal/store"
)

// Manager manages job scheduling and execution.
type Manager struct {
	cfg      *config.Config
	st       *store.Store
	art      *artifact.Manager
	mailSvc  *mail.Service
	links    *link.Manager
	log      *slog.Logger
	memCache *cache.Cache
	geo      GeoEnricher
	nodeGeo  NodeGeoResolver
	auditRec *audit.Recorder

	cronSched *cron.Cron
	handlers  map[string]config.JobConfig

	// schedMu guards the scheduler, its entries and the DB override snapshot.
	// Database reads and writes go through the store outside this lock except
	// for the short startup/reload snapshot swaps.
	schedMu         sync.RWMutex
	entries         map[string]cron.EntryID
	overrides       map[string]store.JobSchedule
	schedulesLoaded bool
	runCtx          context.Context

	mu       sync.Mutex
	running  map[string]struct{}
	stopCh   chan struct{}
	wg       sync.WaitGroup
	started  bool
	location *time.Location

	obsMu sync.RWMutex
	obs   Observer
}

// NewManager creates a new Manager.
func NewManager(cfg *config.Config, st *store.Store, art *artifact.Manager, mailSvc *mail.Service,
	links *link.Manager, log *slog.Logger, memCache *cache.Cache) (*Manager, error) {
	loc, err := cfg.Location()
	if err != nil {
		return nil, fmt.Errorf("load timezone: %w", err)
	}
	m := &Manager{
		cfg:       cfg,
		st:        st,
		art:       art,
		mailSvc:   mailSvc,
		links:     links,
		log:       log,
		memCache:  memCache,
		entries:   make(map[string]cron.EntryID),
		handlers:  make(map[string]config.JobConfig),
		overrides: make(map[string]store.JobSchedule),
		running:   make(map[string]struct{}),
		stopCh:    make(chan struct{}),
		location:  loc,
	}
	for _, j := range cfg.Jobs {
		m.handlers[j.Name] = j
	}
	return m, nil
}

// SetGeoEnricher installs the optional geo/naming step. Passing nil disables
// geo enrichment and leaves upstream node names untouched.
func (m *Manager) SetGeoEnricher(enricher GeoEnricher) {
	m.mu.Lock()
	m.geo = enricher
	m.mu.Unlock()
}

func (m *Manager) geoEnricher() GeoEnricher {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.geo
}

// SetNodeGeoResolver installs the optional per-node geo metadata source used by
// the node inventory. It must not affect names or fail a run.
func (m *Manager) SetNodeGeoResolver(resolver NodeGeoResolver) {
	m.mu.Lock()
	m.nodeGeo = resolver
	m.mu.Unlock()
}

func (m *Manager) nodeGeoResolver() NodeGeoResolver {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.nodeGeo
}

// SetAuditRecorder installs the unified audit recorder used for
// job.upstream_fetch and job.artifact_publish rows. Passing nil disables job
// audit writing.
func (m *Manager) SetAuditRecorder(rec *audit.Recorder) {
	m.mu.Lock()
	m.auditRec = rec
	m.mu.Unlock()
}

func (m *Manager) auditRecorder() *audit.Recorder {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.auditRec
}

// enrichGeo runs the optional enrichment step and normalizes simple and
// detailed enrichers to one result type.
func (m *Manager) enrichGeo(ctx context.Context, jobName string, nodes []parser.ProxyNode) (GeoResult, error) {
	enricher := m.geoEnricher()
	if enricher == nil {
		return GeoResult{Nodes: nodes}, nil
	}
	if detailed, ok := enricher.(DetailedGeoEnricher); ok {
		return detailed.EnrichDetailed(ctx, jobName, nodes)
	}
	updated, err := enricher.Enrich(ctx, jobName, nodes)
	return GeoResult{Nodes: updated}, err
}

// UpsertArtifacts ensures all configured jobs have artifact records.
func (m *Manager) UpsertArtifacts(ctx context.Context) error {
	for _, j := range m.cfg.Jobs {
		_, err := m.st.Artifacts().Upsert(ctx, &store.Artifact{
			Slug:        j.Slug,
			Filename:    j.Filename,
			ContentType: j.ContentType,
		})
		if err != nil {
			return fmt.Errorf("upsert artifact %s: %w", j.Slug, err)
		}
	}
	return nil
}

// Start begins cron scheduling. Each job uses its database override when one
// exists and is enabled, otherwise jobs[].cron from config; paused overrides
// and empty expressions produce no entry.
func (m *Manager) Start(ctx context.Context) {
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return
	}
	m.started = true
	m.mu.Unlock()

	m.ensureSchedulesLoaded(ctx)

	m.schedMu.Lock()
	sched := cron.New(cron.WithLocation(m.location))
	m.cronSched = sched
	m.runCtx = ctx
	m.entries = make(map[string]cron.EntryID)
	for _, j := range m.cfg.Jobs {
		plan := m.planLocked(j)
		if !plan.enabled {
			continue
		}
		eid, err := sched.AddFunc(plan.cron, m.cronTrigger(ctx, j.Name))
		if err != nil {
			m.log.Error("cron add failed", "job", j.Name, "cron", plan.cron, "err", err)
			continue
		}
		m.entries[j.Name] = eid
		m.log.Info("scheduled", "job", j.Name, "cron", plan.cron, "source", plan.source)
	}
	m.schedMu.Unlock()
	sched.Start()
}

// cronTrigger returns the callback used for one scheduled job.
func (m *Manager) cronTrigger(ctx context.Context, name string) func() {
	return func() {
		m.StartRun(ctx, name, "cron")
	}
}

// Stop signals the manager to stop and waits for running jobs.
func (m *Manager) Stop(ctx context.Context) {
	m.mu.Lock()
	if !m.started {
		m.mu.Unlock()
		return
	}
	m.started = false
	close(m.stopCh)
	m.mu.Unlock()

	m.schedMu.Lock()
	sched := m.cronSched
	m.cronSched = nil
	m.entries = make(map[string]cron.EntryID)
	m.schedMu.Unlock()

	if sched != nil {
		stopCtx := sched.Stop()
		select {
		case <-stopCtx.Done():
		case <-ctx.Done():
		}
	}

	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// JobNames returns the list of configured job names.
func (m *Manager) JobNames() []string {
	var names []string
	for _, j := range m.cfg.Jobs {
		names = append(names, j.Name)
	}
	return names
}

// Def returns the config for a named job.
func (m *Manager) Def(name string) (config.JobConfig, bool) {
	j, ok := m.handlers[name]
	return j, ok
}

// StartRun triggers a background run. Returns run ID, skipped flag, and error.
func (m *Manager) StartRun(ctx context.Context, name, trigger string) (int64, bool, error) {
	runID, skipped, err := m.createRun(ctx, name, trigger)
	if err != nil {
		return 0, false, err
	}
	if skipped {
		return runID, true, nil
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		runCtx, cancel := context.WithCancel(context.Background())
		defer cancel()
		// Link to parent stop signal
		go func() {
			select {
			case <-m.stopCh:
				cancel()
			case <-runCtx.Done():
			}
		}()
		m.executeRun(runCtx, name, trigger, runID)
	}()
	return runID, false, nil
}

// RunSync runs a job synchronously.
func (m *Manager) RunSync(ctx context.Context, name, trigger string) (int64, bool, error) {
	runID, skipped, err := m.createRun(ctx, name, trigger)
	if err != nil {
		return 0, false, err
	}
	if skipped {
		return runID, true, nil
	}
	m.executeRun(ctx, name, trigger, runID)
	return runID, false, nil
}

func (m *Manager) createRun(ctx context.Context, name, trigger string) (int64, bool, error) {
	// In-process single-flight check first; the DB check covers stale runs
	// from a previous process.
	m.mu.Lock()
	_, alreadyRunning := m.running[name]
	m.mu.Unlock()
	if alreadyRunning {
		return m.createSkippedRun(ctx, name, trigger)
	}
	active, err := m.st.Runs().HasActive(ctx, name)
	if err != nil {
		return 0, false, fmt.Errorf("check active: %w", err)
	}
	if active {
		return m.createSkippedRun(ctx, name, trigger)
	}

	m.mu.Lock()
	if _, exists := m.running[name]; exists {
		m.mu.Unlock()
		return m.createSkippedRun(ctx, name, trigger)
	}
	m.running[name] = struct{}{}
	m.mu.Unlock()

	now := time.Now().Unix()
	r := &store.Run{
		JobName:   name,
		Trigger:   trigger,
		Status:    "queued",
		CreatedAt: now,
	}
	id, err := m.st.Runs().Create(ctx, r)
	if err != nil {
		m.mu.Lock()
		delete(m.running, name)
		m.mu.Unlock()
		return 0, false, fmt.Errorf("create run: %w", err)
	}
	return id, false, nil
}

func (m *Manager) createSkippedRun(ctx context.Context, name, trigger string) (int64, bool, error) {
	now := time.Now().Unix()
	id, err := m.st.Runs().Create(ctx, &store.Run{
		JobName:    name,
		Trigger:    trigger,
		Status:     "skipped",
		CreatedAt:  now,
		StartedAt:  &now,
		FinishedAt: &now,
		Error:      "同任务已有运行中的实例",
	})
	if err != nil {
		return 0, false, fmt.Errorf("create skipped run: %w", err)
	}
	if obs := m.observer(); obs != nil {
		obs.ObserveJobRun(name, "skipped", trigger, 0)
	}
	return id, true, nil
}

func (m *Manager) executeRun(ctx context.Context, name, trigger string, runID int64) {
	started := time.Now()
	obs := m.observer()
	if obs != nil {
		obs.SetJobInProgress(name, 1)
	}
	var result runResult
	defer func() {
		if obs != nil {
			status := "failed"
			if result.success {
				status = "success"
			}
			obs.ObserveJobRun(name, status, trigger, time.Since(started).Seconds())
			if result.success && result.finished {
				obs.SetJobLastSuccess(name, time.Now().Unix())
			}
			obs.SetJobInProgress(name, 0)
		}
		m.mu.Lock()
		delete(m.running, name)
		m.mu.Unlock()
	}()

	j, ok := m.handlers[name]
	if !ok {
		r := newRunner(m, config.JobConfig{}, runID)
		result.finished = r.finishRun(ctx, false, fmt.Errorf("unknown job: %s", name)) == nil
		return
	}

	r := newRunner(m, j, runID)
	result = r.run(ctx, name, trigger)
}
