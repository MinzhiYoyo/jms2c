package store

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"
)

const (
	// emailPendingTTL keeps the outbox count query off every scrape.
	emailPendingTTL = 30 * time.Second
	// emailPendingMaxAge is how long a cached value may survive query failures
	// before it is considered too stale to republish
	emailPendingMaxAge       = 5 * time.Minute
	emailPendingQueryTimeout = 2 * time.Second
)

// Observer is the narrow metrics seam for database-derived gauges. It is
// satisfied structurally by *metrics.Metrics: SetEmailPending updates the
// per-template outbox gauge and ObserveDBSize stats <data.dir>/jms2c.db*.
// A nil Observer is valid.
type Observer interface {
	SetEmailPending(template string, n int)
	ObserveDBSize()
}

// StoreMetrics refreshes database-derived gauges on demand. It keeps the
// last successful pending count for 30s and never runs SQL on an HTTP request
// path; call Refresh from the metrics scrape hook only.
type StoreMetrics struct {
	st  *Store
	now func() time.Time

	mu          sync.Mutex
	obs         Observer
	pending     map[string]int
	attemptedAt time.Time
	succeededAt time.Time
}

// NewMetrics creates a gauge refresher for st. obs may be nil and can be set
// later with SetObserver.
func NewMetrics(st *Store, obs Observer) *StoreMetrics {
	return &StoreMetrics{
		st:      st,
		now:     time.Now,
		obs:     obs,
		pending: make(map[string]int),
	}
}

// SetObserver installs the optional metrics observer.
func (m *StoreMetrics) SetObserver(obs Observer) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.obs = obs
	m.mu.Unlock()
}

// SetMetrics is an alias for SetObserver.
func (m *StoreMetrics) SetMetrics(obs Observer) {
	m.SetObserver(obs)
}

func (m *StoreMetrics) observer() Observer {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.obs
}

// Refresh updates jms2c_db_size_bytes and jms2c_email_pending. DB size is
// delegated to the metrics value, which stats the configured data directory.
// Pending counts are queried at most once per 30s; a query failure returns an
// error and keeps the previous values.
func (m *StoreMetrics) Refresh(ctx context.Context) error {
	if m == nil {
		return nil
	}
	obs := m.observer()
	if obs == nil {
		return nil
	}
	obs.ObserveDBSize()
	if err := m.RefreshPending(ctx); err != nil {
		return err
	}
	return nil
}

// RefreshPending refreshes jms2c_email_pending only.
func (m *StoreMetrics) RefreshPending(ctx context.Context) error {
	if m == nil {
		return nil
	}
	obs := m.observer()
	if obs == nil {
		return nil
	}
	if m.st == nil {
		return errors.New("store: metrics refresher has no store")
	}

	now := m.now()
	m.mu.Lock()
	if !m.attemptedAt.IsZero() && now.Sub(m.attemptedAt) < emailPendingTTL {
		m.mu.Unlock()
		return nil
	}
	m.attemptedAt = now
	// The single connection pool plus this lock make concurrent scrapes reuse
	// one query instead of piling up.
	counts, err := m.st.PendingEmailCounts(ctx)
	if err != nil {
		previous := m.pending
		stale := !m.succeededAt.IsZero() && now.Sub(m.succeededAt) > emailPendingMaxAge
		m.mu.Unlock()
		// The bundled metrics value only exposes Set, so a stale series is
		// left in place; observers that can delete a label opt in here.
		if stale {
			if deleter, ok := obs.(interface{ DeleteEmailPending(string) }); ok {
				for template := range previous {
					deleter.DeleteEmailPending(template)
				}
			}
		}
		return err
	}
	previous := m.pending
	m.pending = counts
	m.succeededAt = now

	updates := make(map[string]int, len(previous)+len(counts))
	for template, n := range counts {
		updates[template] = n
	}
	// Publish zero for templates that no longer have pending rows so a gauge
	// never sticks at an old positive value.
	for template := range previous {
		if _, ok := counts[template]; !ok {
			updates[template] = 0
		}
	}
	m.mu.Unlock()

	templates := make([]string, 0, len(updates))
	for template := range updates {
		templates = append(templates, template)
	}
	sort.Strings(templates)
	for _, template := range templates {
		obs.SetEmailPending(template, updates[template])
	}
	return nil
}

// PendingEmailCounts returns pending and sending outbox rows grouped by
// template. It uses the 30s-cached path only through StoreMetrics; this helper
// is the single query itself and must not be called from request handlers.
func (s *Store) PendingEmailCounts(ctx context.Context) (map[string]int, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("store: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	queryCtx, cancel := context.WithTimeout(ctx, emailPendingQueryTimeout)
	defer cancel()

	rows, err := s.db.QueryContext(queryCtx, `
		SELECT template, COUNT(*)
		FROM email_outbox
		WHERE status IN ('pending','sending')
		GROUP BY template`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	counts := make(map[string]int)
	for rows.Next() {
		var template string
		var n int
		if err := rows.Scan(&template, &n); err != nil {
			return nil, err
		}
		counts[template] = n
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return counts, nil
}

// SetObserver installs a gauge observer on this Store. It is a convenience for
// wiring code that already holds *Store; the cached state lives in one
// StoreMetrics per Store for the process lifetime.
func (s *Store) SetObserver(obs Observer) {
	if s == nil {
		return
	}
	s.metricsHandle().SetObserver(obs)
}

// SetMetrics is an alias for SetObserver.
func (s *Store) SetMetrics(obs Observer) {
	s.SetObserver(obs)
}

// RefreshMetrics refreshes the gauges using the observer installed with
// SetObserver/SetMetrics. Call it from the metrics scrape hook.
func (s *Store) RefreshMetrics(ctx context.Context) error {
	if s == nil {
		return nil
	}
	return s.metricsHandle().Refresh(ctx)
}

var storeMetricsHandles sync.Map // map[*Store]*StoreMetrics

func (s *Store) metricsHandle() *StoreMetrics {
	if handle, ok := storeMetricsHandles.Load(s); ok {
		return handle.(*StoreMetrics)
	}
	handle, _ := storeMetricsHandles.LoadOrStore(s, NewMetrics(s, nil))
	return handle.(*StoreMetrics)
}
