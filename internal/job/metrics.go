package job

// Observer is the narrow metrics seam used by the job scheduler and runner.
// It is satisfied structurally by *metrics.Metrics; tests inject fakes. A nil
// Observer is valid and every call site guards on nil.
type Observer interface {
	ObserveJobRun(job, status, trigger string, seconds float64)
	SetJobLastSuccess(job string, ts int64)
	SetJobInProgress(job string, n int)
	ObserveArtifactPublish(job string, changed bool)
}

// SetObserver installs the optional metrics observer. Passing nil disables
// job metrics. It is safe to call while runs are in flight.
func (m *Manager) SetObserver(obs Observer) {
	if m == nil {
		return
	}
	m.obsMu.Lock()
	m.obs = obs
	m.obsMu.Unlock()
}

// SetMetrics is an alias for SetObserver for wiring code that passes the
// application metrics value.
func (m *Manager) SetMetrics(obs Observer) {
	m.SetObserver(obs)
}

func (m *Manager) observer() Observer {
	if m == nil {
		return nil
	}
	m.obsMu.RLock()
	defer m.obsMu.RUnlock()
	return m.obs
}

// runResult carries the in-memory outcome of one execution. success is the
// business result of doRun; finished reports whether the run row was updated.
type runResult struct {
	success  bool
	finished bool
}
