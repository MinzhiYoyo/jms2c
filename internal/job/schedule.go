package job

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/robfig/cron/v3"
	"jms2c/internal/config"
	"jms2c/internal/store"
)

const (
	// ScheduleSourceConfig means the job currently follows jobs[].cron.
	ScheduleSourceConfig = "config"
	// ScheduleSourceDB means a job_schedules row is in effect (including a pause).
	ScheduleSourceDB = "db"

	maxCronLength = 128
)

var (
	// ErrUnknownJob is returned when a schedule update names a job that is not
	// present in the current configuration.
	ErrUnknownJob = errors.New("job: unknown job")
	// ErrInvalidCron is returned for any expression that is not a strict
	// five-field cron.
	ErrInvalidCron = errors.New("job: invalid cron")
)

// strictCronParser accepts exactly minute, hour, day-of-month, month and
// day-of-week. It deliberately omits cron.Descriptor, so @daily and @every are
// rejected instead of silently accepted by ParseStandard.
var strictCronParser = cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow)

// NormalizeCron collapses runs of whitespace and trims the expression. The
// stored and scheduled value always uses this form.
func NormalizeCron(expr string) string {
	return strings.Join(strings.Fields(expr), " ")
}

// ValidateCron accepts only a strict five-field cron expression. It rejects
// empty input, descriptors, timezone prefixes, line breaks, more or fewer than
// five fields and expressions longer than the database limit.
func ValidateCron(expr string) error {
	if strings.ContainsAny(expr, "\r\n") {
		return fmt.Errorf("%w: line breaks are not allowed", ErrInvalidCron)
	}
	raw := strings.TrimSpace(expr)
	if raw == "" {
		return fmt.Errorf("%w: empty expression", ErrInvalidCron)
	}
	if strings.HasPrefix(raw, "@") {
		return fmt.Errorf("%w: descriptors such as @daily are not supported", ErrInvalidCron)
	}
	upper := strings.ToUpper(raw)
	if strings.HasPrefix(upper, "TZ=") || strings.HasPrefix(upper, "CRON_TZ=") {
		return fmt.Errorf("%w: timezone prefixes are not supported", ErrInvalidCron)
	}
	normalized := NormalizeCron(raw)
	if len(normalized) > maxCronLength {
		return fmt.Errorf("%w: expression is longer than %d bytes", ErrInvalidCron, maxCronLength)
	}
	if fields := strings.Fields(normalized); len(fields) != 5 {
		return fmt.Errorf("%w: expected exactly 5 fields, got %d", ErrInvalidCron, len(fields))
	}
	if _, err := strictCronParser.Parse(normalized); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidCron, err)
	}
	return nil
}

// ScheduleInfo is a read-only snapshot of one configured job schedule.
type ScheduleInfo struct {
	Name string
	// Cron is the effective cron used by the scheduler. It is empty when the
	// job is paused or only runs manually.
	Cron string
	// ConfigCron is jobs[].cron, kept for display even when overridden.
	ConfigCron string
	// StoredCron is the database override cron, including while paused. It is
	// empty when no override row exists.
	StoredCron string
	Timezone   string
	// Enabled is false for a paused job, an empty config cron or an invalid
	// config cron that could not be scheduled.
	Enabled bool
	// Source is ScheduleSourceConfig or ScheduleSourceDB.
	Source string
	// Revision is the database override revision, or zero without a row.
	Revision int64
	// NextRun is zero when Cron is empty or could not be parsed.
	NextRun time.Time
	// LastRun is the creation time of the most recent run, or zero without one.
	LastRun time.Time
	// LastResult is the status of the most recent run.
	LastResult string
}

type schedulePlan struct {
	cron       string
	enabled    bool
	source     string
	storedCron string
	revision   int64
}

// ScheduleInfo returns one snapshot per configured job. Existing overrides and
// the most recent run are read from the store; calling it does not start or
// change the scheduler.
func (m *Manager) ScheduleInfo() []ScheduleInfo {
	m.ensureSchedulesLoaded(context.Background())

	now := time.Now().In(m.location)
	infos := make([]ScheduleInfo, 0, len(m.cfg.Jobs))

	m.schedMu.RLock()
	for _, j := range m.cfg.Jobs {
		plan := m.planLocked(j)
		info := ScheduleInfo{
			Name:       j.Name,
			Cron:       plan.cron,
			ConfigCron: NormalizeCron(j.Cron),
			StoredCron: plan.storedCron,
			Timezone:   m.location.String(),
			Enabled:    plan.enabled,
			Source:     plan.source,
			Revision:   plan.revision,
		}
		if plan.enabled {
			if schedule, err := strictCronParser.Parse(plan.cron); err == nil {
				info.NextRun = schedule.Next(now)
			}
		}
		infos = append(infos, info)
	}
	m.schedMu.RUnlock()

	if m.st != nil {
		for i := range infos {
			runs, _, err := m.st.Runs().List(context.Background(), store.RunFilter{
				JobName: infos[i].Name,
				Limit:   1,
			})
			if err != nil {
				m.log.Warn("list job runs for schedule", "job", infos[i].Name, "err", err)
				continue
			}
			if len(runs) > 0 {
				infos[i].LastRun = time.Unix(runs[0].CreatedAt, 0).In(m.location)
				infos[i].LastResult = runs[0].Status
			}
		}
	}
	return infos
}

// ApplySchedule hot-applies an already persisted override row to one job. The
// caller commits the database row first. An invalid cron or unknown job is
// rejected without changing the current entry; when the scheduler is not
// running only the in-memory snapshot changes.
func (m *Manager) ApplySchedule(row store.JobSchedule) error {
	name := strings.TrimSpace(row.JobName)
	j, ok := m.handlers[name]
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownJob, name)
	}
	row.JobName = name
	if err := ValidateCron(row.Cron); err != nil {
		return err
	}
	row.Cron = NormalizeCron(row.Cron)
	if row.Timezone == "" {
		row.Timezone = m.location.String()
	}
	newCron := ""
	if row.Enabled {
		newCron = row.Cron
	}

	m.schedMu.Lock()
	defer m.schedMu.Unlock()
	oldPlan := m.planLocked(j)
	oldCron := ""
	if oldPlan.enabled {
		oldCron = oldPlan.cron
	}
	if err := m.replaceEntryLocked(name, oldCron, newCron); err != nil {
		return err
	}
	m.overrides[name] = row
	m.schedulesLoaded = true
	return nil
}

// ResetSchedule removes the in-memory override and restores jobs[].cron for one
// job. It is safe to call for an orphan name: the database row is deleted by the
// caller and there is no scheduler entry to restore.
func (m *Manager) ResetSchedule(name string) error {
	name = strings.TrimSpace(name)

	m.schedMu.Lock()
	defer m.schedMu.Unlock()

	row, hadRow := m.overrides[name]
	if !hadRow {
		return nil
	}
	j, configured := m.handlers[name]
	oldCron := ""
	if configured {
		plan := m.planLocked(j)
		if plan.enabled {
			oldCron = plan.cron
		}
	}

	delete(m.overrides, name)
	m.schedulesLoaded = true
	if !configured {
		return nil
	}

	plan := m.planLocked(j)
	newCron := ""
	if plan.enabled {
		newCron = plan.cron
	}
	if err := m.replaceEntryLocked(name, oldCron, newCron); err != nil {
		m.overrides[name] = row
		return err
	}
	return nil
}

// ReloadSchedules replaces the in-memory snapshot from job_schedules and
// re-applies every configured job. It is mainly useful after a manual database
// change or an external writer; normal saves use ApplySchedule instead.
func (m *Manager) ReloadSchedules(ctx context.Context) error {
	overrides, err := m.readOverrides(ctx)
	if err != nil {
		return fmt.Errorf("reload job schedules: %w", err)
	}

	m.schedMu.Lock()
	defer m.schedMu.Unlock()

	oldCrons := make(map[string]string, len(m.cfg.Jobs))
	for _, j := range m.cfg.Jobs {
		plan := m.planLocked(j)
		if plan.enabled {
			oldCrons[j.Name] = plan.cron
		}
	}
	m.overrides = overrides
	m.schedulesLoaded = true

	var firstErr error
	for _, j := range m.cfg.Jobs {
		plan := m.planLocked(j)
		newCron := ""
		if plan.enabled {
			newCron = plan.cron
		}
		if err := m.replaceEntryLocked(j.Name, oldCrons[j.Name], newCron); err != nil {
			m.log.Error("apply reloaded schedule failed", "job", j.Name, "err", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// ensureSchedulesLoaded reads job_schedules once for this process. A store
// error is logged and retried on the next call so a transient failure does not
// permanently pin every job to config. The database read happens outside
// schedMu, so a caller holding a store transaction cannot deadlock with it.
func (m *Manager) ensureSchedulesLoaded(ctx context.Context) {
	m.schedMu.RLock()
	loaded := m.schedulesLoaded
	m.schedMu.RUnlock()
	if loaded {
		return
	}

	overrides, err := m.readOverrides(ctx)
	if err != nil {
		m.log.Error("load job schedules", "err", err)
		return
	}

	m.schedMu.Lock()
	defer m.schedMu.Unlock()
	if m.schedulesLoaded {
		return
	}
	m.overrides = overrides
	m.schedulesLoaded = true
}

// readOverrides loads and filters database rows. Orphan rows and enabled rows
// with an unparseable cron are logged and ignored; an invalid row never makes
// the process fail to start or prevents the configured cron from being used.
func (m *Manager) readOverrides(ctx context.Context) (map[string]store.JobSchedule, error) {
	out := make(map[string]store.JobSchedule)
	if m.st == nil {
		return out, nil
	}
	rows, err := m.st.Schedules().List(ctx)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		row.JobName = strings.TrimSpace(row.JobName)
		if _, ok := m.handlers[row.JobName]; !ok {
			m.log.Warn("orphan job schedule ignored", "job", row.JobName)
			continue
		}
		if row.Enabled {
			if err := ValidateCron(row.Cron); err != nil {
				m.log.Error("invalid job schedule ignored; using config cron",
					"job", row.JobName, "err", err)
				continue
			}
		}
		row.Cron = NormalizeCron(row.Cron)
		out[row.JobName] = row
	}
	return out, nil
}

// planLocked resolves the effective plan for one configured job. Callers must
// hold schedMu.
func (m *Manager) planLocked(j config.JobConfig) schedulePlan {
	if row, ok := m.overrides[j.Name]; ok {
		plan := schedulePlan{
			source:     ScheduleSourceDB,
			storedCron: row.Cron,
			revision:   row.Revision,
		}
		if row.Enabled {
			plan.cron = row.Cron
			plan.enabled = true
		}
		return plan
	}

	rawConfig := strings.TrimSpace(j.Cron)
	if rawConfig == "" {
		return schedulePlan{source: ScheduleSourceConfig}
	}
	configCron := NormalizeCron(rawConfig)
	if err := ValidateCron(rawConfig); err != nil {
		m.log.Error("invalid config cron; job is not scheduled", "job", j.Name, "err", err)
		return schedulePlan{cron: configCron, source: ScheduleSourceConfig}
	}
	return schedulePlan{cron: configCron, enabled: true, source: ScheduleSourceConfig}
}

// replaceEntryLocked atomically swaps one job's cron entry. The new expression
// is parsed before the old entry is removed; if adding it still fails the
// previous entry is restored. Callers must hold schedMu.
func (m *Manager) replaceEntryLocked(name, oldCron, newCron string) error {
	if m.cronSched == nil {
		return nil
	}
	if newCron != "" {
		// Fail before touching the old entry so a bad expression can never
		// leave the job unscheduled.
		if _, err := strictCronParser.Parse(newCron); err != nil {
			return fmt.Errorf("apply job schedule %s: %w", name, err)
		}
	}
	_, hadEntry := m.entries[name]
	if eid, ok := m.entries[name]; ok {
		m.cronSched.Remove(eid)
		delete(m.entries, name)
	}
	if newCron == "" {
		return nil
	}

	ctx := m.runCtx
	if ctx == nil {
		ctx = context.Background()
	}
	eid, err := m.cronSched.AddFunc(newCron, m.cronTrigger(ctx, name))
	if err == nil {
		m.entries[name] = eid
		return nil
	}
	if hadEntry && oldCron != "" {
		restored, restoreErr := m.cronSched.AddFunc(oldCron, m.cronTrigger(ctx, name))
		if restoreErr == nil {
			m.entries[name] = restored
		} else {
			m.log.Error("restore cron entry failed", "job", name, "err", restoreErr)
		}
	}
	return fmt.Errorf("apply job schedule %s: %w", name, err)
}
