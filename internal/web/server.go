package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	netmail "net/mail"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"jms2c/internal/account"
	"jms2c/internal/artifact"
	"jms2c/internal/audit"
	"jms2c/internal/auth"
	"jms2c/internal/auth/mfa"
	"jms2c/internal/config"
	"jms2c/internal/digest"
	"jms2c/internal/geo"
	"jms2c/internal/impersonation"
	"jms2c/internal/job"
	"jms2c/internal/link"
	"jms2c/internal/logger"
	"jms2c/internal/mail"
	"jms2c/internal/metrics"
	"jms2c/internal/oidc"
	"jms2c/internal/quota"
	"jms2c/internal/store"
)

//go:embed all:templates
var templatesFS embed.FS

//go:embed all:static
var staticFS embed.FS

const (
	// maxRequestIDLen bounds a client-supplied X-Request-Id. Longer values are
	// replaced with a generated ID before they reach audit rows or logs.
	maxRequestIDLen = 64
	// maxNextLen bounds the post-login return path on both the web and OIDC
	// sides (internal/oidc uses the same limit).
	maxNextLen = 2048
	// maxEmailLen is the RFC 5321 maximum mailbox length.
	maxEmailLen = 254
	// maxOneTimeTokenLen bounds reset and invite tokens read from a form or a
	// query so an oversized value is rejected before hashing or auditing.
	maxOneTimeTokenLen = 512
	// maxRequestHeaderBytes is the HTTP server header cap applied to the
	// handler chain. main.go also sets http.Server.MaxHeaderBytes.
	maxRequestHeaderBytes = 64 << 10
	// maxLoggedPathLen bounds one access-log path field.
	maxLoggedPathLen = 2048
)

// Deps holds the dependencies for the web server.
type Deps struct {
	Config    *config.Config
	Store     *store.Store
	Auth      *auth.Service
	Account   *account.Service
	Links     *link.Manager
	Artifacts *artifact.Manager
	Jobs      *job.Manager
	Mail      *mail.Service
	Audit     *audit.Recorder
	Log       *slog.Logger

	// LinkService owns the pre-R3 multi-link model. It stays for the legacy
	// handlers that are no longer routed.
	LinkService *link.Service
	// New builds one from Links, Store and Audit when nil.
	SingleLinks *link.SingleService
	// Impersonation owns read-only administrator impersonation sessions
	// when nil.
	Impersonation *impersonation.Service
	// MFA owns TOTP enrollment, recovery codes and login challenges
	// enrollment UI and skips the second factor.
	MFA *mfa.Service
	// OIDC owns external SSO providers and account bindings
	OIDC *oidc.Manager

	// GeoService is the live MMDB reader service used by Geo enrichment. It
	// may be nil when geo is disabled or no database was available at startup.
	GeoService *geo.Service
	// GeoMeta is the metadata of the database opened at startup.
	GeoMeta geo.Metadata
	// GeoAdmin and GeoMMDB are optional injections for tests. New builds them
	// from the store and config when nil.
	GeoAdmin *geo.AdminService
	GeoMMDB  *geo.MMDBManager

	// substitutes a disabled instance when nil, so older callers keep working.
	Metrics *metrics.Metrics
	// MetricsStatus records the last successful scrape for the settings page.
	// main wraps the independent listener with MetricsScrapeHandler.
	MetricsStatus *MetricsStatus
	// Nil disables quota enforcement.
	Quota *quota.Service
	// Digest owns weekly digest opt-in cancellation and unsubscribe token
	Digest *digest.Service
}

// Server renders HTML pages and exposes HTTP handlers.
type Server struct {
	deps          Deps
	mux           *http.ServeMux
	templates     map[string]*template.Template
	maxBody       int64
	staticHandler http.Handler
	sessions      *auth.SessionManager
	limiter       *auth.Limiter
	hasher        *auth.PasswordHasher
	geoAdmin      *geo.AdminService
	geoMMDB       *geo.MMDBManager
	metricsStatus *MetricsStatus

	// storageHealth caches the backend health probe so the settings page does
	// not run a remote HEAD request on every render.
	storageMu          sync.Mutex
	storageChecked     time.Time
	storageHealthValue string
	storageHealthAt    string

	// stay fields so tests can inject small limits without changing config.
	auditExportMaxRows   int
	auditExportMaxBytes  int64
	auditExportBatchRows int
	auditExportPerMinute int
}

// New builds a Server from dependencies.
func New(deps Deps) (*Server, error) {
	if deps.Config == nil {
		return nil, fmt.Errorf("config required")
	}
	if deps.Store == nil {
		return nil, fmt.Errorf("store required")
	}
	if deps.Log == nil {
		return nil, fmt.Errorf("logger required")
	}
	if deps.Account == nil {
		// Keep older callers and tests working with the lifecycle defaults.
		deps.Account = account.New(deps.Store)
	}
	if deps.LinkService == nil && deps.Links != nil {
		deps.LinkService = link.NewService(deps.Links, deps.Store.UserLinks(), link.ServiceConfig{
			MaxPerUser:           deps.Config.Security.Links.MaxPerUser,
			NameMaxLen:           deps.Config.Security.Links.NameMaxLen,
			LastUsedTouchSeconds: deps.Config.Security.Links.LastUsedTouchSeconds,
			AcceptLegacyTokens:   deps.Config.Security.Links.AcceptLegacyTokens,
		})
	}
	if deps.SingleLinks == nil && deps.Links != nil {
		var rec link.AuditWriter
		if deps.Audit != nil {
			rec = deps.Audit
		}
		deps.SingleLinks = link.NewSingleService(deps.Links, deps.Store, rec)
	}
	if deps.Impersonation == nil {
		deps.Impersonation = impersonation.New(deps.Store, deps.Config, deps.Log)
	}
	if deps.Metrics == nil {
		deps.Metrics = metrics.Noop()
	}
	if deps.MetricsStatus == nil {
		deps.MetricsStatus = NewMetricsStatus()
	}
	if deps.Digest == nil {
		deps.Digest = digest.New(deps.Store, deps.Config, deps.Mail, deps.Log)
	}

	geoAdmin := deps.GeoAdmin
	if geoAdmin == nil {
		var knownJobs []string
		if deps.Jobs != nil {
			knownJobs = deps.Jobs.JobNames()
		}
		geoAdmin = geo.NewAdminService(deps.Store, geo.AdminOptions{
			KnownJobs:    knownJobs,
			PreviewLimit: deps.Config.Geo.Admin.PreviewLimit,
			Template:     deps.Config.Geo.Naming.Template,
			SeqWidth:     deps.Config.Geo.Naming.SeqWidth,
		})
	}
	geoMMDB := deps.GeoMMDB
	if geoMMDB == nil {
		manager, err := geo.NewMMDBManager(deps.Store, geo.MMDBAdminOptions{
			GeoDir:              filepath.Join(deps.Config.Data.Dir, "geo"),
			IncomingDir:         deps.Config.Geo.Admin.IncomingDir,
			Service:             deps.GeoService,
			MaxFileBytes:        deps.Config.Geo.Admin.MaxFileBytes,
			MaxDecompressedSize: deps.Config.Geo.Admin.MaxDecompressedBytes,
			KeepRetired:         deps.Config.Geo.Admin.KeepRetired,
			KeepRetiredSet:      true,
			MaxStaleness:        deps.Config.Geo.MaxStaleness.Duration(),
		})
		if err != nil {
			return nil, fmt.Errorf("geo MMDB manager: %w", err)
		}
		geoMMDB = manager
	}

	s := &Server{
		deps:          deps,
		mux:           http.NewServeMux(),
		maxBody:       deps.Config.Server.MaxBodyBytes,
		sessions:      auth.NewSessionManager(deps.Store, deps.Config),
		limiter:       auth.NewLimiter(),
		hasher:        auth.NewPasswordHasher(deps.Config.Security.Argon2),
		geoAdmin:      geoAdmin,
		geoMMDB:       geoMMDB,
		metricsStatus: deps.MetricsStatus,

		auditExportMaxRows:   auditExportMaxRows,
		auditExportMaxBytes:  auditExportMaxBytes,
		auditExportBatchRows: auditExportBatchRows,
		auditExportPerMinute: auditExportPerMinute,
	}

	tmpl, err := s.parseTemplates()
	if err != nil {
		return nil, fmt.Errorf("parse templates: %w", err)
	}
	s.templates = tmpl

	s.staticHandler = http.FileServer(http.FS(staticFS))
	s.routes()
	return s, nil
}

// Handler returns the full middleware chain.
func (s *Server) Handler() http.Handler {
	return s.requestID(
		s.requestLog(
			s.recoverPanic(
				s.securityHeaders(
					s.headerLimit(
						s.bodyLimit(
							s.auditCapture(
								s.sessionMW(
									s.auditFinalize(s.mux),
								),
							),
						),
					),
				),
			),
		),
	)
}

// routes registers the R3 route table only. Features removed in R3 keep their
// legacy handler code but are not reachable from the mux.
func (s *Server) routes() {
	s.mux.Handle("GET /static/", cacheStatic(s.staticHandler))

	// Public
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /login", s.handleLogin)
	s.mux.HandleFunc("POST /login", s.handleLogin)
	s.mux.HandleFunc("POST /logout", s.handleLogoutR3)
	s.mux.HandleFunc("GET /d/{token}/{slug}", s.handleDownload)

	// User
	s.mux.HandleFunc("GET /account", s.requireUser(s.handleAccount))
	s.mux.HandleFunc("GET /account/settings", s.requireUser(s.handleAccountSettings))
	s.mux.HandleFunc("POST /account/link/rotate", s.requireUser(s.handleAccountLinkRotate))
	s.mux.HandleFunc("POST /account/password", s.requireUser(s.handleAccountPassword))
	s.mux.HandleFunc("POST /account/notifications", s.requireUser(s.handleAccountNotifications))
	s.mux.HandleFunc("GET /account/notifications", s.requireUser(s.handleAccountNotifications))

	// Admin overview
	s.mux.HandleFunc("GET /admin", s.requireAdmin(s.handleAdminR3))
	s.mux.HandleFunc("POST /admin/users", s.requireAdmin(s.handleAdminUserCreateR3))
	s.mux.HandleFunc("POST /admin/users/{id}/password", s.requireAdmin(s.handleAdminUserPasswordR3))
	s.mux.HandleFunc("POST /admin/users/{id}/link/rotate", s.requireAdmin(s.handleAdminUserLinkRotateR3))
	s.mux.HandleFunc("POST /admin/users/{id}/disable", s.requireAdmin(s.handleAdminUserDisableR3))
	s.mux.HandleFunc("POST /admin/users/{id}/enable", s.requireAdmin(s.handleAdminUserEnableR3))
	s.mux.HandleFunc("POST /admin/users/{id}/email", s.requireAdmin(s.handleAdminUserEmailR3))

	// Admin audit and settings
	s.mux.HandleFunc("GET /admin/audit", s.requireAdmin(s.handleAdminAuditR3))
	s.mux.HandleFunc("GET /admin/settings", s.requireAdmin(s.handleAdminSettingsR3))
	s.mux.HandleFunc("POST /admin/settings/password", s.requireAdmin(s.handleAdminSettingsPasswordR3))
	s.mux.HandleFunc("POST /admin/settings/schedule", s.requireAdmin(s.handleAdminScheduleR3))
	s.mux.HandleFunc("POST /admin/settings/notifications", s.requireAdmin(s.handleAdminNotificationsR3))
	s.mux.HandleFunc("POST /admin/jobs/{name}/run", s.requireAdmin(s.handleAdminJobRunR3))

	// Failed mail
	s.mux.HandleFunc("POST /admin/email/{id}/retry", s.requireAdmin(s.handleAdminEmailRetryR3))
	s.mux.HandleFunc("POST /admin/email/{id}/delete", s.requireAdmin(s.handleAdminEmailDeleteR3))
	s.mux.HandleFunc("POST /admin/email/{id}/unsuppress", s.requireAdmin(s.handleAdminEmailUnsuppressR3))

	// Home / unknown. GET / redirects to the login page; every other
	// unregistered path returns 404.
	s.mux.HandleFunc("GET /", s.handleHomeR3)
	s.mux.HandleFunc("/", s.handleNotFoundR3)
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------

// cacheStatic gives embedded static assets a short public cache. HTML pages
// keep the global no-store policy set by securityHeaders.
func cacheStatic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := sanitizeRequestID(r.Header.Get("X-Request-Id"))
		if id == "" {
			id = generateRequestID()
		}
		w.Header().Set("X-Request-Id", id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxRequestID{}, id)))
	})
}

// headerLimit is defense in depth for http.Server.MaxHeaderBytes: a handler
// reached without the server cap (proxied, embedded or tested directly) still
// rejects oversized request metadata with 431 instead of letting it flow into
// audit rows and logs.
func (s *Server) headerLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		size := len(r.Method) + len(r.RequestURI) + len(r.Proto) + len(r.Host)
		for name, values := range r.Header {
			size += len(name) + 2
			for _, value := range values {
				size += len(value) + 2
			}
		}
		if size > maxRequestHeaderBytes {
			http.Error(w, "Request Header Fields Too Large", http.StatusRequestHeaderFieldsTooLarge)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// sanitizeRequestID accepts a short, printable client request ID and returns ""
// for anything else so the caller can generate a safe value. A client-controlled
// identifier must never create an unbounded audit row or log line.
func sanitizeRequestID(raw string) string {
	id := strings.TrimSpace(raw)
	if id == "" || len(id) > maxRequestIDLen {
		return ""
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x20 || id[i] == 0x7f {
			return ""
		}
	}
	return id
}

func (s *Server) requestLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		state := &requestState{started: start}
		r = withRequestState(r, state)
		wrapped := &responseWriter{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			latency := time.Since(start)
			rawPath := r.URL.RequestURI()
			// OIDC callbacks carry state and code in the query. They must not
			if strings.HasPrefix(r.URL.Path, "/auth/oidc/") {
				rawPath = r.URL.Path
			}
			path := clampHeaderValue(logger.RedactPath(rawPath), maxLoggedPathLen)
			id, _ := r.Context().Value(ctxRequestID{}).(string)
			ip, _ := s.clientIP(r)
			attrs := []any{
				slog.String("method", r.Method),
				slog.String("path", path),
				slog.Int("status", wrapped.status),
				slog.String("request_id", id),
				slog.Duration("latency", latency),
				slog.Int64("bytes", wrapped.bytes),
				slog.String("ip", ip),
			}
			if state.userID != nil {
				attrs = append(attrs, slog.Int64("user_id", *state.userID))
			}
			if s.deps.Metrics != nil && s.deps.Metrics.Enabled() && r.URL.Path == s.metricsPath() &&
				!s.deps.Metrics.Allowed(r.RemoteAddr) {
				attrs = append(attrs, slog.Bool("metrics_denied", true))
			}
			if wrapped.status == http.StatusTooManyRequests {
				attrs = append(attrs, slog.Bool("rate_limited", true))
				if retryAfter := wrapped.Header().Get("Retry-After"); retryAfter != "" {
					if seconds, err := strconv.Atoi(retryAfter); err == nil {
						attrs = append(attrs, slog.Int("retry_after_s", seconds))
					} else {
						attrs = append(attrs, slog.String("retry_after_s", retryAfter))
					}
				}
			}
			s.deps.Log.Info("request", attrs...)
		}()
		next.ServeHTTP(wrapped, r)
	})
}

func (s *Server) recoverPanic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			rec := recover()
			if rec == nil {
				return
			}
			// The download handler aborts the connection after the response has
			// started. It has already written its failed audit row, so let the
			// net/http server close the connection without a second 500 page.
			if rec == http.ErrAbortHandler {
				panic(rec)
			}
			id, _ := r.Context().Value(ctxRequestID{}).(string)
			s.deps.Log.Error("panic recovered",
				slog.Any("recover", rec),
				slog.String("request_id", id),
			)
			s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
			// auditFinalize is skipped while the panic unwinds, so write the
			// http.panic row here, after the 500 body so bytes are accurate.
			s.recordPanicAudit(w, r, rec)
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) bodyLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, s.maxBody)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) sessionMW(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		rawCookie := s.sessionFromCookie(r)
		var user *store.User
		var sess *store.Session
		if rawCookie != "" {
			var err error
			sess, user, err = s.sessions.Load(r.Context(), rawCookie)
			if err != nil {
				sess = nil
				user = nil
				s.sessions.ClearCookie(w)
			}
		}
		if sess != nil && user != nil {
			ctx = context.WithValue(ctx, ctxUser{}, user)
			ctx = context.WithValue(ctx, ctxRealUser{}, user)
			ctx = context.WithValue(ctx, ctxSession{}, sess)
			ctx = context.WithValue(ctx, ctxCSRF{}, sess.CSRFToken)
			if entry := audit.EntryFromContext(ctx); entry != nil {
				actorID := user.ID
				entry.SetActor(&actorID, user.Role, user.Name, user.Email)
			}
			if state := requestStateFrom(r); state != nil {
				userID := user.ID
				state.userID = &userID
			}
		} else {
			csrf := s.anonCSRFToken(w, r)
			ctx = context.WithValue(ctx, ctxCSRF{}, csrf)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.sessionUser(r) == nil {
			nextURL := r.URL.RequestURI()
			if nextURL == "" {
				nextURL = "/"
			}
			http.Redirect(w, r, "/login?next="+nextURL, http.StatusFound)
			return
		}
		next(w, r)
	}
}

// requireUser gates the user pages. An administrator has no subscription of
// their own, so /account/* redirects to the admin overview.
func (s *Server) requireUser(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := s.sessionUser(r)
		if user == nil {
			nextURL := r.URL.RequestURI()
			if nextURL == "" {
				nextURL = "/"
			}
			http.Redirect(w, r, "/login?next="+nextURL, http.StatusFound)
			return
		}
		if user.IsAdmin() {
			http.Redirect(w, r, "/admin", http.StatusFound)
			return
		}
		next(w, r)
	}
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := s.sessionUser(r)
		if user == nil {
			nextURL := r.URL.RequestURI()
			if nextURL == "" {
				nextURL = "/"
			}
			http.Redirect(w, r, "/login?next="+nextURL, http.StatusFound)
			return
		}
		if !user.IsAdmin() {
			s.renderError(w, r, http.StatusForbidden, "Forbidden")
			return
		}
		next(w, r)
	}
}

// ---------------------------------------------------------------------------
// Context keys
// ---------------------------------------------------------------------------

type ctxRequestID struct{}
type ctxUser struct{}
type ctxRealUser struct{}
type ctxSession struct{}
type ctxCSRF struct{}
type ctxImpersonation struct{}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func (s *Server) sessionUser(r *http.Request) *store.User {
	u, _ := r.Context().Value(ctxUser{}).(*store.User)
	return u
}

// realSessionUser returns the administrator behind an impersonation cookie.
// It is used for audit actors and for ending the session; page rendering always
// uses the effective user from sessionUser.
func (s *Server) realSessionUser(r *http.Request) *store.User {
	u, _ := r.Context().Value(ctxRealUser{}).(*store.User)
	return u
}

func (s *Server) sessionFromCookie(r *http.Request) string {
	c, err := r.Cookie(s.sessions.CookieName())
	if err != nil {
		return ""
	}
	return c.Value
}

func (s *Server) anonCSRFToken(w http.ResponseWriter, r *http.Request) string {
	c, err := r.Cookie("jms_csrf")
	if err == nil && c.Value != "" {
		return c.Value
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	tok := hex.EncodeToString(b)
	http.SetCookie(w, &http.Cookie{
		Name:     "jms_csrf",
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.deps.Config.Server.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
	return tok
}

func (s *Server) csrfValid(r *http.Request) bool {
	tok := r.PostFormValue("_csrf")
	if tok == "" {
		tok = r.Header.Get("X-CSRF-Token")
	}
	if tok == "" {
		return false
	}
	if sess, ok := r.Context().Value(ctxSession{}).(*store.Session); ok && sess != nil {
		return auth.ValidateCSRF(sess.CSRFToken, tok)
	}
	c, err := r.Cookie("jms_csrf")
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(tok)) == 1
}

func (s *Server) parseTemplates() (map[string]*template.Template, error) {
	funcMap := template.FuncMap{
		"formatTime": func(ts int64) string {
			if ts == 0 {
				return ""
			}
			loc, _ := s.deps.Config.Location()
			if loc == nil {
				loc = time.Local
			}
			return time.Unix(ts, 0).In(loc).Format("2006-01-02 15:04:05")
		},
		"formatDate": func(ts int64) string {
			if ts == 0 {
				return ""
			}
			loc, _ := s.deps.Config.Location()
			if loc == nil {
				loc = time.Local
			}
			return time.Unix(ts, 0).In(loc).Format("2006-01-02")
		},
		"formatDateTimeLocal": func(ts *int64) string {
			if ts == nil || *ts == 0 {
				return ""
			}
			loc, _ := s.deps.Config.Location()
			if loc == nil {
				loc = time.Local
			}
			return time.Unix(*ts, 0).In(loc).Format("2006-01-02T15:04")
		},
		"publicURL": func(path string) string {
			return s.deps.Config.PublicURL(path)
		},
		"formatDuration": func(start, finish *int64) string {
			if start == nil || finish == nil || *finish < *start {
				return "—"
			}
			return strconv.FormatInt(*finish-*start, 10) + "s"
		},
		"linkStatus": func(u *store.User, now int64) string {
			if u == nil {
				return ""
			}
			switch u.LinkStatus(now) {
			case "ok":
				return "正常"
			case "off":
				return "已关闭"
			case "blocked":
				return "管理员封禁"
			case "expired":
				return "已过期"
			default:
				return "账号不可用"
			}
		},
		"linkViewStatus": linkViewStatus,
		"linkViewTone":   linkViewTone,
		"statusTone":     statusTone,
		"statusLabel":    statusLabel,
		"pathPrefix":     pathPrefix,
		"inc":            func(i int) int { return i + 1 },
		"dec":            func(i int) int { return i - 1 },
		"deref": func(p *int64) int64 {
			if p == nil {
				return 0
			}
			return *p
		},
		"derefString": func(p *string) string {
			if p == nil {
				return ""
			}
			return *p
		},
		"linkToken": func(userID int64, version int) string {
			return s.deps.Links.Token(userID, version)
		},
		"safePathJoin": func(base, path string) string {
			if !strings.HasSuffix(base, "/") {
				base += "/"
			}
			if strings.HasPrefix(path, "/") {
				path = path[1:]
			}
			return base + path
		},
		"reasonLabel":      reasonLabel,
		"shortHash":        shortHash,
		"shortNodeKey":     shortNodeKey,
		"byteSize":         accountByteSize,
		"prettyJSON":       prettyJSON,
		"auditActionLabel": auditActionLabel,
		"auditTargetLabel": auditTargetLabel,
		"auditResultLabel": auditResultLabel,
		"auditResultTone":  auditResultTone,
		"auditReasonLabel": auditReasonLabel,
		"trafficSize":      trafficByteSize,
		"dict": func(values ...any) map[string]any {
			out := make(map[string]any, len(values)/2)
			for i := 0; i+1 < len(values); i += 2 {
				key, ok := values[i].(string)
				if !ok {
					continue
				}
				out[key] = values[i+1]
			}
			return out
		},
	}
	pages, err := templatesFS.ReadDir("templates")
	if err != nil {
		return nil, err
	}
	partials := make([]string, 0)
	for _, entry := range pages {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".html") {
			continue
		}
		// Files beginning with "_" are shared partials, not pages.
		if strings.HasPrefix(name, "_") {
			partials = append(partials, "templates/"+name)
		}
	}
	out := make(map[string]*template.Template)
	for _, entry := range pages {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".html") || name == "layout.html" || name == "jms_layout.html" {
			continue
		}
		if strings.HasPrefix(name, "_") {
			continue
		}
		layoutPath := "templates/layout.html"
		if strings.HasPrefix(name, "jms_") || name == "error.html" {
			layoutPath = "templates/jms_layout.html"
		}
		t, err := template.New("layout").Funcs(funcMap).ParseFS(templatesFS, layoutPath)
		if err != nil {
			return nil, fmt.Errorf("%s layout: %w", name, err)
		}
		if len(partials) > 0 {
			if _, err := t.ParseFS(templatesFS, partials...); err != nil {
				return nil, fmt.Errorf("%s partials: %w", name, err)
			}
		}
		if _, err := t.ParseFS(templatesFS, "templates/"+name); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		out[name] = t
	}
	return out, nil
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, name string, data map[string]any) {
	s.renderStatus(w, r, name, http.StatusOK, data)
}

func (s *Server) renderStatus(w http.ResponseWriter, r *http.Request, name string, status int, data map[string]any) {
	t, ok := s.templates[name]
	if !ok {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	data = s.templateData(r, name, data)
	layout := "layout"
	if strings.HasPrefix(name, "jms_") || name == "error.html" {
		layout = "jms_layout"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := t.ExecuteTemplate(w, layout, data); err != nil {
		s.deps.Log.Error("render template", "template", name, "error", err.Error())
	}
}

// templateData adds the values every page template expects.
func (s *Server) templateData(r *http.Request, page string, data map[string]any) map[string]any {
	if data == nil {
		data = make(map[string]any)
	}
	data["Page"] = page
	data["Request"] = r
	data["User"] = s.sessionUser(r)
	if _, ok := data["CSRF"]; !ok {
		data["CSRF"] = r.Context().Value(ctxCSRF{})
	}
	if imp := s.impersonationFrom(r); imp != nil {
		data["Impersonation"] = s.impersonationView(imp)
	}
	if id, ok := r.Context().Value(ctxRequestID{}).(string); ok {
		data["RequestID"] = id
	}
	return data
}

func (s *Server) renderError(w http.ResponseWriter, r *http.Request, status int, title string) {
	data := map[string]any{"Status": status, "Title": title, "AuthPage": s.sessionUser(r) == nil}
	s.renderStatus(w, r, "error.html", status, data)
}

func (s *Server) redirect(w http.ResponseWriter, r *http.Request, path string) {
	http.Redirect(w, r, path, http.StatusSeeOther)
}

func generateRequestID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return hex.EncodeToString([]byte{0, 0, 0, 0, 0, 0, 0, 0})
	}
	return hex.EncodeToString(b)
}

// statusTone maps user, run, download and link status values to badge tones.
// It accepts strings and numeric status codes so templates can pass either.
func statusTone(value any) string {
	switch strings.ToLower(strings.TrimSpace(fmt.Sprint(value))) {
	case "active", "success", "sent", "ok", "200", "304", "正常":
		return "success"
	case "invited", "queued", "running", "pending", "sending":
		return "info"
	case "skipped", "expired", "off", "已关闭", "已过期":
		return "warning"
	case "disabled", "deleted", "failed", "blocked", "404", "管理员封禁", "账号不可用":
		return "danger"
	default:
		return "neutral"
	}
}

// statusLabel maps known status and role values to Chinese display text.
// Unknown values fall back to their original string so raw values stay visible.
func statusLabel(value any) string {
	if value == nil {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(fmt.Sprint(value))) {
	case "active":
		return "活跃"
	case "invited":
		return "邀请中"
	case "disabled":
		return "已禁用"
	case "deleted":
		return "已删除"
	case "success":
		return "成功"
	case "failed":
		return "失败"
	case "skipped":
		return "跳过"
	case "queued":
		return "排队中"
	case "running":
		return "运行中"
	case "pending":
		return "待处理"
	case "sending":
		return "发送中"
	case "sent":
		return "已发送"
	case "admin":
		return "管理员"
	case "user":
		return "普通用户"
	default:
		return fmt.Sprint(value)
	}
}

// reasonLabel maps download result reason codes to short Chinese labels.
// Unknown or empty values fall back to the raw code (or an em dash).
func reasonLabel(reason string) string {
	switch strings.TrimSpace(reason) {
	case "ok":
		return "成功"
	case "not_modified":
		return "未修改"
	case "invalid_path":
		return "路径无效"
	case "rate_limited":
		return "限速"
	case "invalid_token":
		return "直链无效"
	case "user_not_found":
		return "用户不存在"
	case "link_disabled":
		return "直链已关闭"
	case "link_blocked":
		return "管理员封禁"
	case "link_expired":
		return "已过期"
	case "account_inactive":
		return "账号不可用"
	case "artifact_not_found":
		return "产物不存在"
	case "version_not_found":
		return "版本不存在"
	case "file_missing":
		return "文件缺失"
	case "storage_missing":
		return "存储对象缺失"
	case "storage_unavailable":
		return "存储不可用"
	case "range_not_satisfiable":
		return "区间不满足"
	case "quota":
		return "配额超限"
	case "quota_unavailable":
		return "配额不可用"
	case "stream_failed":
		return "传输中断"
	case "":
		return "—"
	default:
		return reason
	}
}

// shortHash trims a long hash for compact table cells.
func shortHash(hash string) string {
	if len(hash) <= 16 {
		return hash
	}
	return hash[:16] + "…"
}

// pathPrefix reports whether path is prefix itself or a page under it.
// It is used for aria-current on navigation entries.
func pathPrefix(path, prefix string) bool {
	prefix = strings.TrimSuffix(prefix, "/")
	if prefix == "" {
		return strings.HasPrefix(path, "/")
	}
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// responseWriter records the written status code and bytes.
type responseWriter struct {
	http.ResponseWriter
	status  int
	written bool
	bytes   int64
}

func (w *responseWriter) WriteHeader(code int) {
	if w.written {
		return
	}
	w.status = code
	w.written = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *responseWriter) Write(p []byte) (int, error) {
	if !w.written {
		w.status = http.StatusOK
		w.written = true
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	return n, err
}

// Flush forwards to the underlying writer so streamed responses (the audit CSV
// export) reach the client batch by batch.
func (w *responseWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

// ---------------------------------------------------------------------------
// Handlers (stubs in other files)
// ---------------------------------------------------------------------------

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		s.renderError(w, r, http.StatusNotFound, "Page Not Found")
		return
	}
	s.render(w, r, "index.html", nil)
}

// handleHomeR3 sends the root URL to the login page.
func (s *Server) handleHomeR3(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		s.renderError(w, r, http.StatusNotFound, "Page Not Found")
		return
	}
	http.Redirect(w, r, "/login", http.StatusFound)
}

// handleNotFoundR3 is the R3 catch-all: removed routes never fall through to a
// legacy handler.
func (s *Server) handleNotFoundR3(w http.ResponseWriter, r *http.Request) {
	s.renderError(w, r, http.StatusNotFound, "Page Not Found")
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := s.deps.Store.Ping(r.Context()); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"status":"unavailable"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

// ipHash returns the hashed IP for the request.
func (s *Server) ipHash(r *http.Request) string {
	rawIP := s.deps.Audit.ClientIP(r)
	return s.deps.Audit.HashIP(rawIP)
}

// safeNext returns the post-login redirect. Only a same-origin absolute path
// is accepted; administrators land on the admin overview while regular users
// land on their account overview.
func (s *Server) safeNext(next string, user *store.User) string {
	if validLocalNext(next) {
		return next
	}
	if user != nil && user.IsAdmin() {
		return "/admin"
	}
	return "/account"
}

// normalizeNextParam drops an invalid next value before it is rendered into a
// form, an SSO button URL or an audit business field.
func normalizeNextParam(raw string) string {
	if validLocalNext(raw) {
		return raw
	}
	return ""
}

// validLocalNext reports whether next is a single-slash, same-origin path.
// It rejects scheme-relative targets, absolute URLs, backslashes (including
// percent-encoded ones), control characters, fragments and overlong values.
func validLocalNext(next string) bool {
	if next == "" || len(next) > maxNextLen {
		return false
	}
	if hasControlByte(next) {
		return false
	}
	// Browsers treat "\" as "/", so "/\evil.example" is scheme-relative after
	// normalization. Check both the raw and the percent-decoded form.
	decoded := next
	if value, err := url.PathUnescape(next); err == nil {
		decoded = value
	}
	if strings.ContainsRune(next, '\\') || strings.ContainsRune(decoded, '\\') {
		return false
	}
	if hasControlByte(decoded) {
		return false
	}
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		return false
	}
	if strings.HasPrefix(decoded, "//") {
		return false
	}
	parsed, err := url.Parse(next)
	if err != nil || parsed.IsAbs() || parsed.Scheme != "" || parsed.Host != "" ||
		parsed.User != nil || parsed.Fragment != "" {
		return false
	}
	if !strings.HasPrefix(parsed.Path, "/") || strings.HasPrefix(parsed.Path, "//") ||
		strings.Contains(parsed.Path, "\\") {
		return false
	}
	return true
}

func hasControlByte(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] == 0x7f {
			return true
		}
	}
	return false
}

func validEmail(email string) bool {
	addr, err := netmail.ParseAddress(strings.TrimSpace(email))
	return err == nil && strings.EqualFold(addr.Address, strings.TrimSpace(email))
}

func parseIDParam(path, prefix string) (int64, bool) {
	rest := strings.TrimPrefix(path, prefix)
	rest = strings.TrimSuffix(rest, "/")
	if rest == "" {
		return 0, false
	}
	id, err := strconv.ParseInt(rest, 10, 64)
	if err != nil {
		return 0, false
	}
	return id, true
}

func parseIDAction(path, prefix string) (id int64, action string, ok bool) {
	rest := strings.TrimPrefix(path, prefix)
	rest = strings.TrimSuffix(rest, "/")
	if rest == "" {
		return 0, "", false
	}
	parts := strings.SplitN(rest, "/", 2)
	id, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return 0, "", false
	}
	if len(parts) == 1 {
		return id, "", true
	}
	return id, parts[1], true
}
