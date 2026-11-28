package job

import (
	"net/url"
	"regexp"
	"strings"
)

// urlPattern matches absolute URLs inside free-form error text. Quotes and
// angle brackets are excluded so the replacement keeps the surrounding text
// readable.
var urlPattern = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>]+`)

// urlQueryPattern is the fallback used for fragments that are not recognized
// as a full URL.
var urlQueryPattern = regexp.MustCompile(`\?[^\s"]+`)

// redactURL keeps only the scheme and authority of a URL. Userinfo (username
// and password), path, query and fragment are removed because subscription
// URLs commonly carry credentials in every one of those positions.
func redactURL(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "[redacted-url]"
	}
	return parsed.Scheme + "://" + parsed.Host
}

// upstreamHost returns the host name of a subscription URL and nothing else.
// It is the only URL component allowed in logs and audit rows.
func upstreamHost(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" {
		return ""
	}
	return parsed.Hostname()
}

// sanitizeLog flattens newlines and removes URL credentials and paths from
// text that may be written to the run log, application log or failure mail.
func sanitizeLog(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = urlPattern.ReplaceAllStringFunc(s, redactURL)
	return urlQueryPattern.ReplaceAllString(s, "?[redacted]")
}
