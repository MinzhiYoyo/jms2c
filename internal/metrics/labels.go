package metrics

import (
	"net"
	"strconv"
	"strings"
	"unicode"
)

const otherLabel = "other"

// staticRouteSegments is the reviewable vocabulary of static path segments in
// this application's HTTP routes. RouteLabel only accepts these words and
// {placeholders}; every real ID, slug, token, e-mail, IP or unknown path
// collapses to "other" instead of becoming a label value.
var staticRouteSegments = map[string]struct{}{
	"account":       {},
	"actions":       {},
	"admin":         {},
	"audit":         {},
	"d":             {},
	"downloads":     {},
	"email":         {},
	"export":        {},
	"forgot":        {},
	"geo":           {},
	"healthz":       {},
	"invite":        {},
	"jobs":          {},
	"link":          {},
	"login":         {},
	"logout":        {},
	"metrics":       {},
	"notifications": {},
	"password":      {},
	"preview":       {},
	"release":       {},
	"reset":         {},
	"retry":         {},
	"rotate":        {},
	"runs":          {},
	"schedule":      {},
	"security":      {},
	"settings":      {},
	"static":        {},
	"suppressions":  {},
	"system":        {},
	"toggle":        {},
	"users":         {},
	"expiry":        {},
}

var httpMethods = map[string]struct{}{
	"CONNECT": {},
	"DELETE":  {},
	"GET":     {},
	"HEAD":    {},
	"OPTIONS": {},
	"PATCH":   {},
	"POST":    {},
	"PUT":     {},
	"TRACE":   {},
}

var (
	downloadResults = map[string]struct{}{
		"ok":           {},
		"not_modified": {},
		"denied":       {},
	}
	downloadDeniedReasons = map[string]struct{}{
		"invalid_token":       {},
		"link_disabled":       {},
		"link_blocked":        {},
		"link_expired":        {},
		"account_inactive":    {},
		"artifact_missing":    {},
		"storage_missing":     {},
		"storage_unavailable": {},
		"quota":               {},
		"other":               {},
	}
	quotaScopes = map[string]struct{}{
		"user": {},
		"link": {},
	}
	jobStatuses = map[string]struct{}{
		"success": {},
		"failed":  {},
		"skipped": {},
	}
	jobTriggers = map[string]struct{}{
		"cron":   {},
		"manual": {},
		"cli":    {},
	}
	storeBackends = map[string]struct{}{
		"local": {},
		"s3":    {},
	}
	storeOperations = map[string]struct{}{
		"put":    {},
		"stat":   {},
		"open":   {},
		"delete": {},
		"health": {},
	}
	storeResults = map[string]struct{}{
		"ok":        {},
		"not_found": {},
		"error":     {},
	}
	emailTemplates = map[string]struct{}{
		"invite":           {},
		"reset":            {},
		"password_changed": {},
		"link_rotated":     {},
		"link_blocked":     {},
		"link_unblocked":   {},
		"account_disabled": {},
		"account_enabled":  {},
		"link_expiring":    {},
		"artifact_updated": {},
		"run_failed":       {},
		"weekly_digest":    {},
	}
	emailFailureReasons = map[string]struct{}{
		"retry_exhausted": {},
		"permanent":       {},
		"suppressed":      {},
		"smtp_config":     {},
	}
	bounceKinds = map[string]struct{}{
		"hard":    {},
		"soft":    {},
		"message": {},
		"dsn":     {},
	}
	suppressionActions = map[string]struct{}{
		"blocked":  {},
		"released": {},
	}
	auditResults = map[string]struct{}{
		"ok":    {},
		"error": {},
	}
)

// RouteLabel converts a Go 1.22 ServeMux pattern (optionally prefixed with an
// HTTP method) into a bounded route label. Static segments must be known route
// words and dynamic segments must be placeholders such as {id} or {token}.
// Empty, malformed, or concrete paths (IDs, tokens, e-mails, IPs, hashes) map
// to "other".
func RouteLabel(pattern string) string {
	p := strings.TrimSpace(pattern)
	if p == "" || p == otherLabel {
		return otherLabel
	}

	if i := strings.IndexByte(p, ' '); i >= 0 {
		fields := strings.Fields(p)
		if len(fields) != 2 || !isHTTPMethod(fields[0]) || !strings.HasPrefix(fields[1], "/") {
			return otherLabel
		}
		p = fields[1]
	}

	if p == "/" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "?#\\") {
		return otherLabel
	}

	raw := strings.Split(p[1:], "/")
	out := make([]string, 0, len(raw))
	for i, seg := range raw {
		switch {
		case seg == "":
			if i != len(raw)-1 {
				return otherLabel
			}
			out = append(out, "")
		case seg == "{$}":
			if i != len(raw)-1 {
				return otherLabel
			}
			if len(raw) == 1 {
				return "/"
			}
		case strings.HasPrefix(seg, "{"):
			if !validPlaceholder(seg) {
				return otherLabel
			}
			out = append(out, seg)
		default:
			if _, ok := staticRouteSegments[seg]; !ok {
				return otherLabel
			}
			out = append(out, seg)
		}
	}
	if len(out) == 0 {
		return "/"
	}
	return "/" + strings.Join(out, "/")
}

func validPlaceholder(seg string) bool {
	if len(seg) < 3 || !strings.HasSuffix(seg, "}") {
		return false
	}
	name := seg[1 : len(seg)-1]
	if name == "$" {
		return true
	}
	if strings.HasSuffix(name, "...") {
		name = strings.TrimSuffix(name, "...")
	}
	if name == "" {
		return false
	}
	for i, r := range name {
		switch {
		case r == '_':
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case i > 0 && r >= '0' && r <= '9':
		default:
			return false
		}
	}
	return true
}

func isHTTPMethod(method string) bool {
	_, ok := httpMethods[method]
	return ok
}

func methodLabel(method string) string {
	m := strings.ToUpper(strings.TrimSpace(method))
	if _, ok := httpMethods[m]; ok {
		return m
	}
	return otherLabel
}

func statusLabel(status int) string {
	if status < 100 || status > 599 {
		return otherLabel
	}
	return strconv.Itoa(status)
}

func enumLabel(allowed map[string]struct{}, value string) string {
	if _, ok := allowed[value]; ok {
		return value
	}
	return otherLabel
}

// nameLabel bounds job names and artifact slugs from configuration. Values are
// kept when they look like a name; e-mail addresses, IPs, hashes, UUIDs, all
// digit IDs and path-like strings collapse to "other".
func nameLabel(value string) string {
	v := strings.TrimSpace(value)
	if v == "" || len(v) > 64 || strings.Contains(v, "..") {
		return otherLabel
	}
	if strings.HasPrefix(v, ".") || strings.HasSuffix(v, ".") {
		return otherLabel
	}
	for _, r := range v {
		switch {
		case unicode.IsLetter(r):
		case unicode.IsDigit(r):
		case r == '-', r == '_', r == '.':
		default:
			return otherLabel
		}
	}
	if allDigits(v) || isIP(v) || isUUIDLike(v) || (len(v) >= 16 && isHex(v)) {
		return otherLabel
	}
	return v
}

func allDigits(v string) bool {
	for _, r := range v {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return v != ""
}

func isHex(v string) bool {
	if v == "" {
		return false
	}
	for _, r := range v {
		switch {
		case r >= '0' && r <= '9':
		case r >= 'a' && r <= 'f':
		case r >= 'A' && r <= 'F':
		default:
			return false
		}
	}
	return true
}

func isUUIDLike(v string) bool {
	if len(v) != 36 {
		return false
	}
	if v[8] != '-' || v[13] != '-' || v[18] != '-' || v[23] != '-' {
		return false
	}
	return isHex(strings.ReplaceAll(v, "-", ""))
}

func isIP(v string) bool {
	return net.ParseIP(v) != nil
}
