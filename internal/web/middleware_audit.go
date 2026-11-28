package web

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"jms2c/internal/audit"
	"jms2c/internal/logger"
)

// auditRequestHeaderNames is the request header allowlist from
// Proxy-Authorization are deliberately absent.
var auditRequestHeaderNames = []string{
	"Accept",
	"Accept-Language",
	"Accept-Encoding",
	"Content-Type",
	"Content-Length",
	"Range",
	"If-None-Match",
	"If-Modified-Since",
}

// auditResponseHeaderNames follows §6.3. Only these response headers are kept.
var auditResponseHeaderNames = []string{
	"Content-Type",
	"Content-Length",
	"Location",
	"Content-Disposition",
	"Retry-After",
}

// ctxRequestState carries the mutable per-request slot shared by the outer
// middlewares. Context values themselves are immutable, so requestLog plants
// one pointer that auditCapture/sessionMW fill and the deferred access-log
// writer reads.
type ctxRequestState struct{}

// requestState is written and read on the request goroutine only.
type requestState struct {
	started      time.Time
	entry        *audit.Entry
	userID       *int64
	auditWritten bool
	// route is the ServeMux pattern captured at the innermost handler so the
	// HTTP metrics middleware can use template labels instead of real paths.
	route string
	// skipAudit suppresses the unified row for a handler that must not write
	// an audit event (for example deleting a missing override).
	skipAudit bool
}

func withRequestState(r *http.Request, state *requestState) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), ctxRequestState{}, state))
}

func requestStateFrom(r *http.Request) *requestState {
	if r == nil {
		return nil
	}
	state, _ := r.Context().Value(ctxRequestState{}).(*requestState)
	return state
}

// skipRequestAudit suppresses the unified audit row for this request. It is
// reserved for operations that explicitly must not create an audit event, such
// as deleting a missing Geo override.
func skipRequestAudit(r *http.Request) {
	if state := requestStateFrom(r); state != nil {
		state.skipAudit = true
	}
}

// auditCapture creates the request-side audit entry and puts it on the context.
// Credential query values and the download token in the path are redacted here
// so tokens never reach audit_logs.
func (s *Server) auditCapture(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, ipSource := s.clientIP(r)
		requestID, _ := r.Context().Value(ctxRequestID{}).(string)
		entry := audit.NewEntry(r, requestID, ip, ipSource)
		if r.URL != nil {
			entry.Path = redactAuditPath(r.URL.Path)
			entry.Query = redactAuditQuery(r.URL.RawQuery)
		}
		entry.SetRequestHeaders(auditRequestHeaders(r, ipSource))

		ctx := audit.WithEntry(r.Context(), entry)
		if state := requestStateFrom(r); state != nil {
			state.entry = entry
			if state.started.IsZero() {
				state.started = time.Now()
			}
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// auditFinalize fills the response side and writes the row only when the
// handler explicitly classified the request as a critical event. R3 removed
// the per-request default audit: ordinary page views, 404s and redirects stay
// in the access log.
func (s *Server) auditFinalize(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entry := audit.EntryFromContext(r.Context())
		if entry == nil {
			next.ServeHTTP(w, r)
			return
		}

		next.ServeHTTP(w, r)

		if strings.TrimSpace(entry.AuditType) == "" {
			return
		}

		status := http.StatusOK
		var responseBytes int64
		if recorder, ok := w.(*responseWriter); ok {
			status = recorder.status
			responseBytes = recorder.bytes
		}
		if status == http.StatusTooManyRequests {
			// §4.3/§7.3: rate-limited requests stay in the access log.
			return
		}
		if state := requestStateFrom(r); state != nil && state.skipAudit {
			return
		}

		entry.Finalize(status, responseBytes, auditDurationMs(r))
		entry.ResponseContentType = w.Header().Get("Content-Type")
		captureResponseDetail(entry, w.Header(), status)

		s.writeAuditEntry(r, entry)
	})
}

// finalizeAuditNow writes the request entry when a middleware short-circuits
// before auditFinalize (impersonation redirects and read-only denials).
func (s *Server) finalizeAuditNow(w http.ResponseWriter, r *http.Request) {
	s.finalizeAudit(w, r, 0)
}

// finalizeAudit writes the request entry with an optional status override for
// responses that were aborted after the headers went out.
func (s *Server) finalizeAudit(w http.ResponseWriter, r *http.Request, statusOverride int) {
	entry := audit.EntryFromContext(r.Context())
	if entry == nil {
		return
	}
	status := http.StatusOK
	var responseBytes int64
	if recorder, ok := w.(*responseWriter); ok {
		status = recorder.status
		responseBytes = recorder.bytes
	}
	if statusOverride > 0 {
		status = statusOverride
	}
	entry.Finalize(status, responseBytes, auditDurationMs(r))
	if imp := s.impersonationFrom(r); imp != nil {
		entry.SetBusiness("impersonating", true).
			SetBusiness("impersonation_id", imp.Active.Session.ID).
			SetBusiness("effective_user_id", imp.Active.Target.ID)
		if entry.TargetType == "" {
			entry.SetTarget("user", strconv.FormatInt(imp.Active.Target.ID, 10), imp.Active.Target.Email)
		}
	}
	if strings.TrimSpace(entry.AuditType) == "" {
		entry.SetType(defaultAuditType(r.Method, status, w.Header().Get("Content-Type")))
	}
	entry.ResponseContentType = w.Header().Get("Content-Type")
	captureResponseDetail(entry, w.Header(), status)
	s.writeAuditEntry(r, entry)
}

// defaultAuditType maps unclassified responses to the §4.3 catalog.
func defaultAuditType(method string, status int, contentType string) string {
	switch {
	case status == http.StatusNotFound:
		return audit.TypeHTTPNotFound
	case status == http.StatusMethodNotAllowed:
		return audit.TypeHTTPMethodNotAllowed
	case status >= 500:
		return audit.TypeHTTPError
	case status >= 300 && status < 400:
		return audit.TypeHTTPRedirect
	case method == http.MethodGet && status == http.StatusOK:
		if strings.HasPrefix(contentType, "text/html") {
			return audit.TypePageView
		}
		return audit.TypeHTTPRead
	default:
		return audit.TypeHTTPWrite
	}
}

// auditedPath reports whether a request should produce an audit row.
// §5.1 keeps /healthz and /static/* in the access log only.
func auditedPath(path string) bool {
	if path == "/healthz" {
		return false
	}
	return !strings.HasPrefix(path, "/static/")
}

// auditedPath also excludes the Prometheus endpoint: scrapes are high-frequency
func (s *Server) auditedPath(path string) bool {
	if !auditedPath(path) {
		return false
	}
	if s.deps.Metrics != nil && s.deps.Metrics.Enabled() && path == s.metricsPath() {
		return false
	}
	return true
}

// redactAuditPath replaces the bearer segment of /d/{token}/{slug}. Other
// paths are normalized but returned unchanged. Normalization collapses
// duplicate leading slashes and dot segments so //d/{token}/... cannot hide
// the token from the redaction rule.
func redactAuditPath(requestPath string) string {
	if requestPath == "" || requestPath == "*" {
		return requestPath
	}
	parts := strings.Split(path.Clean("/"+strings.TrimLeft(requestPath, "/")), "/")
	if len(parts) >= 3 && parts[1] == "d" {
		parts[2] = "[redacted]"
	}
	return strings.Join(parts, "/")
}

const (
	auditRedactedValue = "[redacted]"
	maxAuditQueryLen   = 4 * 1024
)

// auditRedactedQueryKeys are compared case-insensitively. Cookie and
// Authorization headers are never read; this list only covers query keys.
var auditRedactedQueryKeys = map[string]struct{}{
	"token":         {},
	"key":           {},
	"code":          {},
	"state":         {},
	"password":      {},
	"passwd":        {},
	"csrf":          {},
	"_csrf":         {},
	"authorization": {},
}

// redactAuditQuery parses raw and replaces credential values with [redacted].
// Non-sensitive parameters keep their values. The re-encoded result is capped
// at 4KB, matching the query length limit from §6.6.
func redactAuditQuery(raw string) string {
	if raw == "" {
		return ""
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return clampAuditQuery(redactAuditQuerySegments(raw))
	}
	changed := false
	for key, list := range values {
		if !auditQueryKeyRedacted(key) {
			continue
		}
		for i := range list {
			list[i] = auditRedactedValue
		}
		changed = true
	}
	if !changed {
		return clampAuditQuery(raw)
	}
	encoded := values.Encode()
	encoded = strings.ReplaceAll(encoded, "%5Bredacted%5D", auditRedactedValue)
	encoded = strings.ReplaceAll(encoded, "%5bredacted%5d", auditRedactedValue)
	return clampAuditQuery(encoded)
}

// redactAuditQuerySegments is the fallback for malformed queries: it rewrites
// only the sensitive key/value pairs and leaves every other segment untouched.
func redactAuditQuerySegments(raw string) string {
	segments := strings.Split(raw, "&")
	for i, segment := range segments {
		// A semicolon is an invalid separator in modern Go, so the whole
		// segment is rewritten if any part of it names a credential key.
		for _, part := range strings.Split(segment, ";") {
			key := part
			if idx := strings.IndexByte(key, '='); idx >= 0 {
				key = key[:idx]
			}
			if decoded, err := url.QueryUnescape(key); err == nil {
				key = decoded
			}
			if auditQueryKeyRedacted(key) {
				segments[i] = key + "=" + auditRedactedValue
				break
			}
		}
	}
	return strings.Join(segments, "&")
}

func auditQueryKeyRedacted(key string) bool {
	_, ok := auditRedactedQueryKeys[strings.ToLower(key)]
	return ok
}

func clampAuditQuery(query string) string {
	if len(query) <= maxAuditQueryLen {
		return query
	}
	return query[:maxAuditQueryLen]
}

func auditRequestHeaders(r *http.Request, ipSource string) map[string]string {
	headers := make(map[string]string, len(auditRequestHeaderNames)+1)
	for _, name := range auditRequestHeaderNames {
		if value := r.Header.Get(name); value != "" {
			headers[name] = value
		}
	}
	if r.ContentLength > 0 {
		if _, ok := headers["Content-Length"]; !ok {
			headers["Content-Length"] = strconv.FormatInt(r.ContentLength, 10)
		}
	}
	// Forwarding headers are client-controlled unless the peer is a trusted
	// proxy; §6.2 only keeps them for xff-sourced addresses.
	if ipSource == "xff" {
		if value := r.Header.Get("X-Forwarded-For"); value != "" {
			headers["X-Forwarded-For"] = value
		}
	}
	return headers
}

func captureResponseDetail(entry *audit.Entry, header http.Header, status int) {
	headers := make(map[string]string, len(auditResponseHeaderNames))
	for _, name := range auditResponseHeaderNames {
		if value := header.Get(name); value != "" {
			// A redirect Location can echo a download token or a credential
			// query parameter; it is redacted like the redirect detail field.
			if strings.EqualFold(name, "Location") {
				value = logger.RedactReferer(value)
			}
			headers[name] = value
		}
	}
	// The OIDC authorization redirect carries state, nonce and the PKCE
	// challenge in the query. Keep that URL out of audit logs.
	if isOIDCAuthorizePath(entry.Path) {
		delete(headers, "Location")
	}
	if len(headers) > 0 {
		entry.SetResponseHeaders(headers)
	}
	if status >= 300 && status < 400 && !isOIDCAuthorizePath(entry.Path) {
		if location := header.Get("Location"); location != "" {
			entry.SetResponseRedirect(location)
		}
	}
}

// isOIDCAuthorizePath reports whether path is an OIDC login or bind start that
// redirects to the identity provider with authorization parameters.
func isOIDCAuthorizePath(path string) bool {
	if strings.HasPrefix(path, "/auth/oidc/") && strings.HasSuffix(path, "/start") {
		return true
	}
	return strings.HasPrefix(path, "/account/settings/identities/") && strings.HasSuffix(path, "/bind")
}

func auditDurationMs(r *http.Request) int64 {
	state := requestStateFrom(r)
	if state == nil || state.started.IsZero() {
		return 0
	}
	return time.Since(state.started).Milliseconds()
}

// writeAuditEntry appends the row and never lets an audit failure change the
// response in stage B. Failures are logged with request_id and audit_type.
func (s *Server) writeAuditEntry(r *http.Request, entry *audit.Entry) {
	if entry == nil {
		return
	}
	if state := requestStateFrom(r); state != nil {
		if state.auditWritten {
			return
		}
		state.auditWritten = true
	}
	if s.deps.Audit == nil {
		s.deps.Log.Error("audit write failed",
			slog.String("request_id", entry.RequestID),
			slog.String("audit_type", entry.AuditType),
			slog.String("path", entry.Path),
			slog.String("error", "audit recorder is not configured"),
		)
		return
	}
	if err := s.deps.Audit.WriteEntry(r.Context(), entry); err != nil {
		s.deps.Log.Error("audit write failed",
			slog.String("request_id", entry.RequestID),
			slog.String("audit_type", entry.AuditType),
			slog.String("path", entry.Path),
			slog.String("error", err.Error()),
		)
	}
}

// recordPanicAudit writes the panic row. auditFinalize sits inside sessionMW
// and is skipped when the panic unwinds through it, so recoverPanic records
// the entry created by auditCapture via requestState. The 500 behavior stays
// unchanged; only the audit row is added.
func (s *Server) recordPanicAudit(w http.ResponseWriter, r *http.Request, recovered any) {
	state := requestStateFrom(r)
	if state == nil || state.entry == nil || state.auditWritten {
		return
	}
	entry := state.entry
	entry.SetType(audit.TypeHTTPPanic).
		SetResult(audit.ResultFailed).
		SetReason("panic").
		SetErrorMessage(fmt.Sprint(recovered))

	var responseBytes int64
	if recorder, ok := w.(*responseWriter); ok {
		responseBytes = recorder.bytes
	}
	duration := int64(0)
	if !state.started.IsZero() {
		duration = time.Since(state.started).Milliseconds()
	}
	entry.Finalize(http.StatusInternalServerError, responseBytes, duration)
	entry.ResponseContentType = "text/html; charset=utf-8"

	s.writeAuditEntry(r, entry)
}

// clientIP returns the resolved client IP and its source, falling back to
// RemoteAddr when no audit recorder is configured.
func (s *Server) clientIP(r *http.Request) (string, string) {
	if s.deps.Audit != nil {
		return s.deps.Audit.ClientIPSource(r)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr, "remote"
	}
	return host, "remote"
}
