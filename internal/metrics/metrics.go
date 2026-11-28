// Package metrics implements the Prometheus metrics defined by
//
// Every Metrics owns an independent prometheus.Registry, so tests and multiple
// application instances never collide with the global default registry. When
// disabled, Metrics keeps nil collectors and every observer method is a no-op.
package metrics

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

const (
	ModeListener = "listener"
	ModePath     = "path"
)

const (
	defaultPath          = "/metrics"
	defaultListen        = "127.0.0.1:9090"
	defaultScrapeTimeout = 5 * time.Second
	minScrapeTimeout     = time.Second
	maxScrapeTimeout     = 30 * time.Second

	databaseFile = "jms2c.db"
)

// Options configures a Metrics instance. The values mirror the metrics section
// of the configuration file; the package deliberately does not import
// internal/config so that it stays independent of the application wiring.
//
// IncludeRuntime is a plain bool: callers wiring configuration defaults should
// pass the configured value (the default configuration enables it).
type Options struct {
	Enabled        bool
	Mode           string
	Path           string
	Listen         string
	AllowCIDRs     []string
	IncludeRuntime bool
	ScrapeTimeout  time.Duration
	DataDir        string
	Version        string
	GoVersion      string
}

// Metrics holds the application collectors and their independent registry.
// A nil *Metrics is valid and behaves like a disabled instance.
type Metrics struct {
	enabled       bool
	mode          string
	path          string
	listen        string
	scrapeTimeout time.Duration
	dataDir       string
	allow         []*net.IPNet
	reg           *prometheus.Registry
	scrapeHandler http.Handler

	httpRequests *prometheus.CounterVec
	httpDuration *prometheus.HistogramVec
	httpBytes    *prometheus.CounterVec
	httpInFlight prometheus.Gauge

	downloadRequests    *prometheus.CounterVec
	downloadBytes       *prometheus.CounterVec
	downloadDuration    *prometheus.HistogramVec
	downloadDenied      *prometheus.CounterVec
	downloadQuotaDenied *prometheus.CounterVec
	downloadRateLimited prometheus.Counter

	jobRuns          *prometheus.CounterVec
	jobDuration      *prometheus.HistogramVec
	jobLastSuccess   *prometheus.GaugeVec
	jobInProgress    *prometheus.GaugeVec
	artifactPublish  *prometheus.CounterVec
	storeOperations  *prometheus.CounterVec
	storeFallbacks   *prometheus.CounterVec
	artifactCacheLen prometheus.Gauge

	emailSent       *prometheus.CounterVec
	emailDuration   *prometheus.HistogramVec
	emailFailed     *prometheus.CounterVec
	emailPending    *prometheus.GaugeVec
	emailBounces    *prometheus.CounterVec
	emailSuppressed *prometheus.CounterVec

	auditWrites   *prometheus.CounterVec
	auditDuration prometheus.Histogram
	auditBytes    prometheus.Counter

	dbSize     *prometheus.GaugeVec
	buildInfo  *prometheus.GaugeVec
	lastScrape prometheus.Gauge
}

var (
	downloadDurationBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}
	jobDurationBuckets      = []float64{0.1, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300, 600, 1800}
	emailDurationBuckets    = []float64{0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}
	auditDurationBuckets    = []float64{0.0001, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1}
)

// New validates opts and, when enabled, builds an isolated registry with all
// application collectors. An empty mode defaults to listener, an empty path to
// /metrics and an empty scrape timeout to 5s.
func New(opts Options) (*Metrics, error) {
	mode := opts.Mode
	if mode == "" {
		mode = ModeListener
	}
	if mode != ModeListener && mode != ModePath {
		return nil, fmt.Errorf("metrics: invalid mode %q", opts.Mode)
	}

	path := opts.Path
	if path == "" {
		path = defaultPath
	}
	if err := validatePath(path); err != nil {
		return nil, err
	}

	timeout := opts.ScrapeTimeout
	if timeout == 0 {
		timeout = defaultScrapeTimeout
	}
	if timeout < minScrapeTimeout || timeout > maxScrapeTimeout {
		return nil, fmt.Errorf("metrics: scrape_timeout %s outside 1s-30s", timeout)
	}

	listen := opts.Listen
	if listen == "" {
		listen = defaultListen
	}
	if err := validateListen(listen); err != nil {
		return nil, err
	}

	allow, err := parseCIDRs(opts.AllowCIDRs)
	if err != nil {
		return nil, err
	}

	if opts.Enabled && mode == ModeListener && len(allow) == 0 && !isLocalListen(listen) {
		return nil, fmt.Errorf("metrics: listen %q is not loopback or private; allow_cidrs is required", listen)
	}

	m := &Metrics{
		enabled:       opts.Enabled,
		mode:          mode,
		path:          path,
		listen:        listen,
		scrapeTimeout: timeout,
		dataDir:       opts.DataDir,
		allow:         allow,
	}
	if !opts.Enabled {
		return m, nil
	}

	m.reg = prometheus.NewRegistry()
	m.buildCollectors()

	registered := []prometheus.Collector{
		m.httpRequests, m.httpDuration, m.httpBytes, m.httpInFlight,
		m.downloadRequests, m.downloadBytes, m.downloadDuration, m.downloadDenied,
		m.downloadQuotaDenied, m.downloadRateLimited,
		m.jobRuns, m.jobDuration, m.jobLastSuccess, m.jobInProgress,
		m.artifactPublish, m.storeOperations, m.storeFallbacks, m.artifactCacheLen,
		m.emailSent, m.emailDuration, m.emailFailed, m.emailPending,
		m.emailBounces, m.emailSuppressed,
		m.auditWrites, m.auditDuration, m.auditBytes,
		m.dbSize, m.buildInfo, m.lastScrape,
	}
	if opts.IncludeRuntime {
		registered = append(registered,
			collectors.NewGoCollector(),
			collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		)
	}
	for _, c := range registered {
		if err := m.reg.Register(c); err != nil {
			return nil, fmt.Errorf("metrics: register collector: %w", err)
		}
	}

	version := opts.Version
	if version == "" {
		version = "dev"
	}
	goVersion := opts.GoVersion
	if goVersion == "" {
		goVersion = runtime.Version()
	}
	m.buildInfo.WithLabelValues(version, goVersion).Set(1)
	m.scrapeHandler = m.newScrapeHandler()
	return m, nil
}

// Noop returns a disabled Metrics. All observer methods are safe on it.
func Noop() *Metrics {
	return &Metrics{}
}

// Enabled reports whether the instance has collectors and may serve scrapes.
func (m *Metrics) Enabled() bool {
	return m != nil && m.enabled
}

func (m *Metrics) buildCollectors() {
	m.httpRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "jms2c_http_requests_total",
		Help: "HTTP requests by route template, method and status.",
	}, []string{"route", "method", "status"})
	m.httpDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "jms2c_http_request_duration_seconds",
		Help:    "Server-side HTTP request duration in seconds.",
		Buckets: prometheus.DefBuckets,
	}, []string{"route", "method"})
	m.httpBytes = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "jms2c_http_response_bytes_total",
		Help: "Response body bytes written by route template.",
	}, []string{"route"})
	m.httpInFlight = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "jms2c_http_in_flight_requests",
		Help: "HTTP requests currently being served.",
	})

	m.downloadRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "jms2c_download_requests_total",
		Help: "Download requests by artifact and result.",
	}, []string{"artifact", "result"})
	m.downloadBytes = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "jms2c_download_bytes_total",
		Help: "Download response bytes written by artifact.",
	}, []string{"artifact"})
	m.downloadDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "jms2c_download_duration_seconds",
		Help:    "Download handling duration in seconds by artifact.",
		Buckets: downloadDurationBuckets,
	}, []string{"artifact"})
	m.downloadDenied = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "jms2c_download_denied_total",
		Help: "Denied download requests by reason.",
	}, []string{"reason"})
	m.downloadQuotaDenied = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "jms2c_download_quota_denied_total",
		Help: "Downloads denied by quota scope.",
	}, []string{"scope"})
	m.downloadRateLimited = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "jms2c_download_rate_limited_total",
		Help: "Downloads rejected by the per-minute rate limit.",
	})

	m.jobRuns = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "jms2c_job_runs_total",
		Help: "Job runs by job, status and trigger.",
	}, []string{"job", "status", "trigger"})
	m.jobDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "jms2c_job_duration_seconds",
		Help:    "Job run duration in seconds.",
		Buckets: jobDurationBuckets,
	}, []string{"job"})
	m.jobLastSuccess = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "jms2c_job_last_success_timestamp_seconds",
		Help: "Unix timestamp of the most recent successful job run.",
	}, []string{"job"})
	m.jobInProgress = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "jms2c_job_in_progress",
		Help: "Job instances currently running.",
	}, []string{"job"})
	m.artifactPublish = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "jms2c_artifact_publish_total",
		Help: "Artifact publish attempts by job and whether content changed.",
	}, []string{"job", "changed"})
	m.storeOperations = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "jms2c_artifact_store_operations_total",
		Help: "Artifact store operations by backend, operation and result.",
	}, []string{"backend", "op", "result"})
	m.storeFallbacks = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "jms2c_artifact_store_fallbacks_total",
		Help: "Artifact read fallbacks between backends.",
	}, []string{"from", "to"})
	m.artifactCacheLen = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "jms2c_artifact_cache_bytes",
		Help: "Current artifact cache occupancy in bytes.",
	})

	m.emailSent = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "jms2c_email_sent_total",
		Help: "Emails sent successfully by template.",
	}, []string{"template"})
	m.emailDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "jms2c_email_send_duration_seconds",
		Help:    "SMTP send duration in seconds by template.",
		Buckets: emailDurationBuckets,
	}, []string{"template"})
	m.emailFailed = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "jms2c_email_failed_total",
		Help: "Failed emails by template and reason.",
	}, []string{"template", "reason"})
	m.emailPending = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "jms2c_email_pending",
		Help: "Outbox messages pending or sending by template.",
	}, []string{"template"})
	m.emailBounces = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "jms2c_email_bounces_total",
		Help: "Email bounces by kind.",
	}, []string{"kind"})
	m.emailSuppressed = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "jms2c_email_suppressed_total",
		Help: "Recipient suppression actions.",
	}, []string{"action"})

	m.auditWrites = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "jms2c_audit_writes_total",
		Help: "Audit writes by result.",
	}, []string{"result"})
	m.auditDuration = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    "jms2c_audit_write_duration_seconds",
		Help:    "Audit write duration in seconds.",
		Buckets: auditDurationBuckets,
	})
	m.auditBytes = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "jms2c_audit_write_bytes_total",
		Help: "Estimated detail_json bytes written to the audit log.",
	})

	m.dbSize = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "jms2c_db_size_bytes",
		Help: "SQLite database file sizes by kind.",
	}, []string{"kind"})
	m.buildInfo = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "jms2c_build_info",
		Help: "Build information; the value is always 1.",
	}, []string{"version", "go_version"})
	m.lastScrape = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "jms2c_metrics_last_scrape_timestamp_seconds",
		Help: "Unix timestamp of the most recent metrics scrape.",
	})
}

// ObserveHTTP records one completed HTTP request. route is a ServeMux pattern
// or an already-normalized route label.
func (m *Metrics) ObserveHTTP(route, method string, status int, seconds float64, bytes int64) {
	if !m.Enabled() {
		return
	}
	route = RouteLabel(route)
	method = methodLabel(method)
	statusValue := statusLabel(status)
	m.httpRequests.WithLabelValues(route, method, statusValue).Inc()
	m.httpDuration.WithLabelValues(route, method).Observe(nonNegative(seconds))
	m.httpBytes.WithLabelValues(route).Add(nonNegativeInt(bytes))
}

// IncInFlight increments the in-flight HTTP request gauge.
func (m *Metrics) IncInFlight() {
	if !m.Enabled() {
		return
	}
	m.httpInFlight.Inc()
}

// DecInFlight decrements the in-flight HTTP request gauge.
func (m *Metrics) DecInFlight() {
	if !m.Enabled() {
		return
	}
	m.httpInFlight.Dec()
}

// BeginHTTP increments the in-flight gauge and returns a function that
// decrements it; defer the returned function from the HTTP middleware.
func (m *Metrics) BeginHTTP() func() {
	m.IncInFlight()
	return m.DecInFlight
}

// ObserveDownload records one download request. result is ok, not_modified or
// denied; bytes must be the bytes actually written (zero for 304).
func (m *Metrics) ObserveDownload(artifact, result string, seconds float64, bytes int64) {
	if !m.Enabled() {
		return
	}
	artifact = nameLabel(artifact)
	result = enumLabel(downloadResults, result)
	m.downloadRequests.WithLabelValues(artifact, result).Inc()
	m.downloadBytes.WithLabelValues(artifact).Add(nonNegativeInt(bytes))
	m.downloadDuration.WithLabelValues(artifact).Observe(nonNegative(seconds))
}

// ObserveDownloadDenied records the detailed reason of a denied download.
// It only updates jms2c_download_denied_total; callers also record the request
// with ObserveDownload(artifact, "denied", ...) so requests_total reflects it.
func (m *Metrics) ObserveDownloadDenied(reason string) {
	if !m.Enabled() {
		return
	}
	m.downloadDenied.WithLabelValues(enumLabel(downloadDeniedReasons, reason)).Inc()
}

// ObserveQuotaDenied records a quota rejection by scope (user or link). Callers
// also record ObserveDownload(artifact, "denied", ...) and, for the detailed
// reason, ObserveDownloadDenied("quota").
func (m *Metrics) ObserveQuotaDenied(scope string) {
	if !m.Enabled() {
		return
	}
	m.downloadQuotaDenied.WithLabelValues(enumLabel(quotaScopes, scope)).Inc()
}

// ObserveDownloadRateLimited records a per-minute download rate limit rejection.
func (m *Metrics) ObserveDownloadRateLimited() {
	if !m.Enabled() {
		return
	}
	m.downloadRateLimited.Inc()
}

// ObserveJobRun records a finished job run.
func (m *Metrics) ObserveJobRun(job, status, trigger string, seconds float64) {
	if !m.Enabled() {
		return
	}
	job = nameLabel(job)
	m.jobRuns.WithLabelValues(job, enumLabel(jobStatuses, status), enumLabel(jobTriggers, trigger)).Inc()
	m.jobDuration.WithLabelValues(job).Observe(nonNegative(seconds))
}

// SetJobLastSuccess records the Unix timestamp of the latest successful run.
func (m *Metrics) SetJobLastSuccess(job string, ts int64) {
	if !m.Enabled() {
		return
	}
	m.jobLastSuccess.WithLabelValues(nameLabel(job)).Set(float64(ts))
}

// SetJobInProgress records how many instances of a job are running.
func (m *Metrics) SetJobInProgress(job string, n int) {
	if !m.Enabled() {
		return
	}
	if n < 0 {
		n = 0
	}
	m.jobInProgress.WithLabelValues(nameLabel(job)).Set(float64(n))
}

// ObserveArtifactPublish records one artifact publish attempt.
func (m *Metrics) ObserveArtifactPublish(job string, changed bool) {
	if !m.Enabled() {
		return
	}
	m.artifactPublish.WithLabelValues(nameLabel(job), strconv.FormatBool(changed)).Inc()
}

// ObserveStoreOp records one artifact store operation.
func (m *Metrics) ObserveStoreOp(backend, op, result string) {
	if !m.Enabled() {
		return
	}
	m.storeOperations.WithLabelValues(
		enumLabel(storeBackends, backend),
		enumLabel(storeOperations, op),
		enumLabel(storeResults, result),
	).Inc()
}

// ObserveStoreFallback records a successful read fallback from one backend to another.
func (m *Metrics) ObserveStoreFallback(from, to string) {
	if !m.Enabled() {
		return
	}
	m.storeFallbacks.WithLabelValues(
		enumLabel(storeBackends, from),
		enumLabel(storeBackends, to),
	).Inc()
}

// SetArtifactCacheBytes records the current artifact cache occupancy.
func (m *Metrics) SetArtifactCacheBytes(n int64) {
	if !m.Enabled() {
		return
	}
	m.artifactCacheLen.Set(nonNegativeInt(n))
}

// ObserveEmailSent records a successful email send.
func (m *Metrics) ObserveEmailSent(template string, seconds float64) {
	if !m.Enabled() {
		return
	}
	template = enumLabel(emailTemplates, template)
	m.emailSent.WithLabelValues(template).Inc()
	m.emailDuration.WithLabelValues(template).Observe(nonNegative(seconds))
}

// ObserveEmailFailed records a failed email send.
func (m *Metrics) ObserveEmailFailed(template, reason string) {
	if !m.Enabled() {
		return
	}
	m.emailFailed.WithLabelValues(
		enumLabel(emailTemplates, template),
		enumLabel(emailFailureReasons, reason),
	).Inc()
}

// SetEmailPending records the pending/sending outbox count for a template.
func (m *Metrics) SetEmailPending(template string, n int) {
	if !m.Enabled() {
		return
	}
	if n < 0 {
		n = 0
	}
	m.emailPending.WithLabelValues(enumLabel(emailTemplates, template)).Set(float64(n))
}

// ObserveEmailBounce records an email bounce by kind.
func (m *Metrics) ObserveEmailBounce(kind string) {
	if !m.Enabled() {
		return
	}
	m.emailBounces.WithLabelValues(enumLabel(bounceKinds, kind)).Inc()
}

// ObserveEmailSuppressed records a suppression action (blocked or released).
func (m *Metrics) ObserveEmailSuppressed(action string) {
	if !m.Enabled() {
		return
	}
	m.emailSuppressed.WithLabelValues(enumLabel(suppressionActions, action)).Inc()
}

// ObserveAuditWrite records one audit row write.
func (m *Metrics) ObserveAuditWrite(result string, seconds float64, bytes int64) {
	if !m.Enabled() {
		return
	}
	m.auditWrites.WithLabelValues(enumLabel(auditResults, result)).Inc()
	m.auditDuration.Observe(nonNegative(seconds))
	m.auditBytes.Add(nonNegativeInt(bytes))
}

// ObserveDBSize stats <data.dir>/jms2c.db, -wal and -shm. Missing files are
// omitted from the gauge; no SQL is executed.
func (m *Metrics) ObserveDBSize() {
	if !m.Enabled() || m.dataDir == "" {
		return
	}
	files := []struct {
		kind string
		name string
	}{
		{"main", databaseFile},
		{"wal", databaseFile + "-wal"},
		{"shm", databaseFile + "-shm"},
	}
	for _, f := range files {
		info, err := os.Stat(filepath.Join(m.dataDir, f.name))
		if err != nil {
			m.dbSize.DeleteLabelValues(f.kind)
			continue
		}
		m.dbSize.WithLabelValues(f.kind).Set(float64(info.Size()))
	}
}

// SetLastScrape records the Unix timestamp of the scrape currently being served.
func (m *Metrics) SetLastScrape(ts int64) {
	if !m.Enabled() || ts <= 0 {
		return
	}
	m.lastScrape.Set(float64(ts))
}

func nonNegative(v float64) float64 {
	if v < 0 {
		return 0
	}
	return v
}

func nonNegativeInt(v int64) float64 {
	if v < 0 {
		return 0
	}
	return float64(v)
}

func validatePath(p string) error {
	if p == "/" || !strings.HasPrefix(p, "/") {
		return fmt.Errorf("metrics: invalid path %q", p)
	}
	if strings.ContainsAny(p, " \t\r\n?#{}%") || strings.Contains(p, "//") {
		return fmt.Errorf("metrics: invalid path %q", p)
	}
	return nil
}

func validateListen(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("metrics: invalid listen address %q: %w", addr, err)
	}
	if port == "" {
		return fmt.Errorf("metrics: invalid listen address %q", addr)
	}
	if strings.ContainsAny(host, " \t\r\n") {
		return fmt.Errorf("metrics: invalid listen address %q", addr)
	}
	return nil
}

func parseCIDRs(values []string) ([]*net.IPNet, error) {
	out := make([]*net.IPNet, 0, len(values))
	for _, raw := range values {
		_, network, err := net.ParseCIDR(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("metrics: invalid allow_cidrs entry %q: %w", raw, err)
		}
		out = append(out, network)
	}
	return out, nil
}

func isLocalListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	host = strings.Trim(host, "[]")
	if i := strings.LastIndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}
