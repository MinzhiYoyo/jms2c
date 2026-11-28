package web

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"jms2c/internal/metrics"
)

// MetricsStatus records the Unix timestamp of the most recent successful
// metrics scrape. Path-mode scrapes mark it inside the server; the independent
// listener marks it through MetricsScrapeHandler, which main installs around
// the Prometheus handler.
type MetricsStatus struct {
	last atomic.Int64
}

// NewMetricsStatus returns an empty status value.
func NewMetricsStatus() *MetricsStatus { return &MetricsStatus{} }

// Mark records a successful scrape.
func (s *MetricsStatus) Mark(ts int64) {
	if s == nil || ts <= 0 {
		return
	}
	s.last.Store(ts)
}

// Last returns the most recent successful scrape timestamp, or zero.
func (s *MetricsStatus) Last() int64 {
	if s == nil {
		return 0
	}
	return s.last.Load()
}

// MetricsScrapeHandler refreshes database-derived gauges and marks a successful
// scrape. allow is checked before the refresh so a rejected peer cannot trigger
// a database query; refresh may be nil. It is exported for the independent
// listener started by main.
func MetricsScrapeHandler(status *MetricsStatus, allow func(*http.Request) bool, refresh func(context.Context) error, next http.Handler) http.Handler {
	if next == nil {
		return http.NotFoundHandler()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if allow == nil || allow(r) {
			if refresh != nil {
				_ = refresh(r.Context())
			}
		}
		rec := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if rec.status == http.StatusOK {
			status.Mark(time.Now().Unix())
		}
	})
}

// metricsMode returns the configured exposure mode, defaulting to listener.
func (s *Server) metricsMode() string {
	mode := strings.TrimSpace(s.deps.Config.Metrics.Mode)
	if mode == "" {
		return metrics.ModeListener
	}
	return mode
}

// metricsPath returns the configured path-mode endpoint.
func (s *Server) metricsPath() string {
	path := strings.TrimSpace(s.deps.Config.Metrics.Path)
	if path == "" {
		return "/metrics"
	}
	return path
}

// metricsHandler serves path mode on the main mux. The Metrics handler already
// enforces the CIDR whitelist and returns 404 to non-whitelisted peers.
func (s *Server) metricsHandler() http.Handler {
	allowed := func(r *http.Request) bool { return s.deps.Metrics.Allowed(r.RemoteAddr) }
	refresh := func(ctx context.Context) error {
		if s.deps.Store == nil {
			return nil
		}
		return s.deps.Store.RefreshMetrics(ctx)
	}
	return MetricsScrapeHandler(s.metricsStatus, allowed, refresh, s.deps.Metrics.Handler())
}

// metricsHTTP records counts, duration, bytes and in-flight requests. It sits
// before rateLimitGlobal so 429 responses are counted, and it skips static
// assets, /healthz and the metrics endpoint itself.
func (s *Server) metricsHTTP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		obs := s.deps.Metrics
		if obs == nil || !obs.Enabled() || s.metricsExcluded(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		obs.IncInFlight()
		defer obs.DecInFlight()

		next.ServeHTTP(w, r)

		status := http.StatusOK
		var written int64
		if rec, ok := w.(*responseWriter); ok {
			status = rec.status
			written = rec.bytes
		}
		route := ""
		if state := requestStateFrom(r); state != nil {
			route = state.route
		}
		obs.ObserveHTTP(route, r.Method, status, time.Since(start).Seconds(), written)
	})
}

func (s *Server) metricsExcluded(path string) bool {
	if strings.HasPrefix(path, "/static/") || path == "/healthz" {
		return true
	}
	return path == s.metricsPath()
}

// metricsRateLimitExempt reports whether this request is the path-mode scrape.
// The Metrics handler still applies the CIDR whitelist.
func (s *Server) metricsRateLimitExempt(r *http.Request) bool {
	if r == nil || s.deps.Metrics == nil || !s.deps.Metrics.Enabled() {
		return false
	}
	if s.metricsMode() != metrics.ModePath {
		return false
	}
	return r.URL.Path == s.metricsPath()
}

// routeCapture copies the ServeMux pattern into the shared request state. The
// mux writes r.Pattern on the request pointer it receives; reading it after the
// handler returns keeps the outer metrics middleware template-based even when
// inner middlewares clone the request.
func (s *Server) routeCapture(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		if state := requestStateFrom(r); state != nil {
			state.route = r.Pattern
		}
	})
}

// statusWriter records the response status without buffering the body.
type statusWriter struct {
	http.ResponseWriter
	status  int
	written bool
}

func (w *statusWriter) WriteHeader(code int) {
	if w.written {
		return
	}
	w.status = code
	w.written = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	if !w.written {
		w.status = http.StatusOK
		w.written = true
	}
	return w.ResponseWriter.Write(p)
}

func (w *statusWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}
