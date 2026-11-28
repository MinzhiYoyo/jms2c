package metrics

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Handler returns the scrape handler. It enforces the source whitelist using
// only the TCP peer address, sets no-store/nosniff, refreshes derived gauges
// before gathering and never records the scrape itself in the HTTP metrics.
// A disabled instance returns a handler that always responds 404.
func (m *Metrics) Handler() http.Handler {
	if !m.Enabled() {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			scrapeHeaders(w)
			http.NotFound(w, r)
		})
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scrapeHeaders(w)
		// Listener mode always exposes exactly /metrics; path mode exposes only
		// the configured path. Other paths are 404, matching an undefined route.
		if m.mode == ModeListener && r.URL.Path != "/metrics" {
			http.NotFound(w, r)
			return
		}
		if m.mode == ModePath && r.URL.Path != m.path {
			http.NotFound(w, r)
			return
		}
		if !m.Allowed(r.RemoteAddr) {
			http.NotFound(w, r)
			return
		}
		m.ObserveDBSize()
		m.SetLastScrape(time.Now().Unix())
		m.scrapeHandler.ServeHTTP(w, r)
	})
}

func (m *Metrics) newScrapeHandler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{
		MaxRequestsInFlight: 1,
		Timeout:             m.scrapeTimeout,
		ErrorHandling:       promhttp.HTTPErrorOnError,
	})
}

// Allowed reports whether remoteAddr (the TCP peer, host:port or bare IP) is in
// allow_cidrs. With an empty allow list only loopback is accepted. Forwarded
// headers are deliberately not part of this decision.
func (m *Metrics) Allowed(remoteAddr string) bool {
	if !m.Enabled() {
		return false
	}
	ip := parseRemoteIP(remoteAddr)
	if ip == nil {
		return false
	}
	if len(m.allow) == 0 {
		return ip.IsLoopback()
	}
	for _, network := range m.allow {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// Listen binds the configured address and serves /metrics until ctx is done.
// It is a no-op when metrics are disabled.
func (m *Metrics) Listen(ctx context.Context) error {
	if !m.Enabled() {
		return nil
	}
	ln, err := net.Listen("tcp", m.listen)
	if err != nil {
		return fmt.Errorf("metrics: listen %s: %w", m.listen, err)
	}
	return m.Serve(ctx, ln)
}

// Serve serves /metrics on ln until ctx is done. All other paths return 404,
// including paths requested from non-whitelisted peers. A disabled instance
// returns immediately without accepting connections.
func (m *Metrics) Serve(ctx context.Context, ln net.Listener) error {
	if !m.Enabled() {
		return nil
	}
	if ln == nil {
		return errors.New("metrics: nil listener")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	srv := &http.Server{
		Handler:           m.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			// Drain the serve goroutine even when a slow scrape delays shutdown.
			_ = srv.Close()
		}
		err := <-errCh
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

func scrapeHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

func parseRemoteIP(remoteAddr string) net.IP {
	host := strings.TrimSpace(remoteAddr)
	if host == "" {
		return nil
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if i := strings.LastIndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	return net.ParseIP(host)
}
