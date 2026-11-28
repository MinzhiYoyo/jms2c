package impersonation

import (
	"net/http"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	"jms2c/internal/store"
)

const (
	// MaxReasonLength is the maximum number of runes kept in reason.
	MaxReasonLength = 200
	// StopPath is the only write endpoint allowed inside an impersonation
	StopPath = "/impersonation/stop"
	// TouchIntervalSeconds is the minimum gap between last_seen_at writes.
	TouchIntervalSeconds int64 = 60
)

// NormalizeReason removes control characters, trims surrounding whitespace and
// enforces MaxReasonLength. The reason is stored as plain text and escaped when
// displayed; it never goes into logs or audit credentials.
func NormalizeReason(raw string) (string, error) {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	reason := strings.TrimSpace(b.String())
	if utf8.RuneCountInString(reason) > MaxReasonLength {
		return "", ErrReasonTooLong
	}
	return reason, nil
}

// Remaining returns the whole seconds left before the session expires. It never
// returns a negative value. Expiry is absolute: created_at + ttl is fixed and
// no call extends it.
func Remaining(sess *store.ImpersonationSession, now int64) int64 {
	if sess == nil || sess.ExpiresAt <= now {
		return 0
	}
	return sess.ExpiresAt - now
}

// IsReadOnlyRequest reports whether method and path may run inside an
// impersonation context. GET and HEAD are allowed; the only allowed write is
// POST /impersonation/stop. Every /admin route and every OIDC login route is
// rejected even for GET, because /auth/oidc/{provider}/start and /callback
// would otherwise mint a state, bind an identity or create a full session for
// the impersonated user.
//
// The caller passes r.URL.Path. The function cleans the path first so encoded
// or doubled separators cannot turn a forbidden /admin or /auth/oidc request
// into an allowed one.
func IsReadOnlyRequest(method, requestPath string) bool {
	p := cleanRequestPath(requestPath)
	if isAdminPath(p) || isOIDCPath(p) {
		return false
	}
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead:
		return true
	case http.MethodPost:
		return p == StopPath
	default:
		return false
	}
}

// IsAdminPath reports whether requestPath belongs to /admin, including /admin
// itself. It is exported so the web layer can choose the audit reason
// admin_route after IsReadOnlyRequest rejects the request.
func IsAdminPath(requestPath string) bool { return isAdminPath(cleanRequestPath(requestPath)) }

func isAdminPath(p string) bool {
	return p == "/admin" || strings.HasPrefix(p, "/admin/")
}

// isOIDCPath reports whether p is the OIDC login endpoint prefix. Both the
// bare prefix and any child path are rejected.
func isOIDCPath(p string) bool {
	return p == "/auth/oidc" || strings.HasPrefix(p, "/auth/oidc/")
}

func cleanRequestPath(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if p == "" {
		return "/"
	}
	cleaned := path.Clean(p)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	return cleaned
}
