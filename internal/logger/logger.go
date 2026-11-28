package logger

import (
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"

	"jms2c/internal/config"
)

// New builds the application logger. stdout is always used; when logging.file
// is set the same records are also written to a size-rotated file.
func New(cfg config.LoggingConfig, dataDir string) (*slog.Logger, io.Closer, error) {
	level := slog.LevelInfo
	switch cfg.Level {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}

	writers := []io.Writer{os.Stdout}
	var closer io.Closer
	if cfg.File != "" {
		path := cfg.File
		if !filepath.IsAbs(path) {
			path = filepath.Join(dataDir, path)
		}
		rw, err := newRotatingWriter(path, int64(cfg.MaxSizeMiB)<<20, cfg.MaxBackups)
		if err != nil {
			return nil, nil, err
		}
		writers = append(writers, rw)
		closer = rw
	}

	w := io.MultiWriter(writers...)
	opts := &slog.HandlerOptions{Level: level}
	var handler slog.Handler
	if cfg.Format == "text" {
		handler = slog.NewTextHandler(w, opts)
	} else {
		handler = slog.NewJSONHandler(w, opts)
	}
	return slog.New(handler), closer, nil
}

type rotatingWriter struct {
	mu         sync.Mutex
	path       string
	maxBytes   int64
	maxBackups int
	file       *os.File
	size       int64
}

func newRotatingWriter(path string, maxBytes int64, maxBackups int) (*rotatingWriter, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("创建日志目录失败：%w", err)
	}
	w := &rotatingWriter{path: path, maxBytes: maxBytes, maxBackups: maxBackups}
	if err := w.open(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *rotatingWriter) open() error {
	f, err := os.OpenFile(w.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("打开日志文件失败：%w", err)
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return fmt.Errorf("读取日志文件信息失败：%w", err)
	}
	w.file = f
	w.size = info.Size()
	return nil
}

func (w *rotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		if err := w.open(); err != nil {
			return 0, err
		}
	}
	if w.maxBytes > 0 && w.size > 0 && w.size+int64(len(p)) > w.maxBytes {
		if err := w.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingWriter) rotate() error {
	if err := w.file.Close(); err != nil {
		return err
	}
	w.file = nil
	if w.maxBackups <= 0 {
		if err := os.Remove(w.path); err != nil && !os.IsNotExist(err) {
			return err
		}
	} else {
		for i := w.maxBackups; i >= 1; i-- {
			from := w.path
			if i > 1 {
				from = fmt.Sprintf("%s.%d", w.path, i-1)
			}
			to := fmt.Sprintf("%s.%d", w.path, i)
			_ = os.Remove(to)
			if err := os.Rename(from, to); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	return w.open()
}

func (w *rotatingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

// RedactPath removes bearer credentials from request paths before logging.
func RedactPath(p string) string {
	if p == "" {
		return p
	}
	u, err := url.Parse(normalizeLogPath(p))
	if err != nil {
		return "/[invalid]"
	}
	redactURLParts(u)
	out := u.Path
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	return readableRedacted(out)
}

// RedactURL removes sensitive query values from a URL string.
func RedactURL(raw string) string {
	if raw == "" {
		return raw
	}
	u, err := url.Parse(normalizeLogURL(raw))
	if err != nil {
		return "[invalid-url]"
	}
	redactURLParts(u)
	return readableRedacted(u.String())
}

// normalizeLogPath collapses duplicate leading slashes and resolves dot
// segments before URL parsing. A request such as //d/{token}/... would
// otherwise parse as a network-path reference and hide the token from the
// /d/ rule. Absolute URLs keep their scheme and host.
func normalizeLogPath(p string) string {
	if p == "" {
		return p
	}
	pathPart, suffix := p, ""
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		pathPart, suffix = p[:i], p[i:]
	}
	if pathPart != "" && pathPart[0] == '/' {
		pathPart = path.Clean("/" + strings.TrimLeft(pathPart, "/"))
	}
	return pathPart + suffix
}

// normalizeLogURL is normalizeLogPath for a referer or redirect. A
// protocol-relative URL (//host/...) normally keeps its host, so only the
// //d/{token} request-path form is rewritten to a single leading slash.
func normalizeLogURL(raw string) string {
	if strings.HasPrefix(raw, "//") {
		trimmed := strings.TrimLeft(raw, "/")
		if trimmed == "d" || strings.HasPrefix(trimmed, "d/") ||
			strings.HasPrefix(trimmed, "d?") || strings.HasPrefix(trimmed, "d#") {
			return "/" + trimmed
		}
		return raw
	}
	return normalizeLogPath(raw)
}

// RedactReferer redacts a Referer header. A Referer can be an absolute URL or a
// relative reference, and it can carry a download token in /d/{token}/ or a
// credential in the query. Both forms go through the same rules as RedactURL.
func RedactReferer(raw string) string {
	if raw == "" {
		return ""
	}
	return RedactURL(raw)
}

func redactURLParts(u *url.URL) {
	// Userinfo can carry a password and must never be logged.
	u.User = nil
	u.Path = cleanURLPath(u.Path)
	parts := strings.Split(u.Path, "/")
	// /d/{token}/{slug}
	if len(parts) >= 3 && parts[1] == "d" {
		parts[2] = "[redacted]"
	}
	u.Path = strings.Join(parts, "/")
	redactQuery(u)
	u.Fragment = ""
}

// cleanURLPath normalises duplicate slashes and dot segments inside a parsed
// URL path, keeping the leading slash. An empty path stays empty.
func cleanURLPath(p string) string {
	if p == "" {
		return p
	}
	cleaned := path.Clean(p)
	if strings.HasPrefix(p, "/") && !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	return cleaned
}

func readableRedacted(s string) string {
	s = strings.ReplaceAll(s, "%5Bredacted%5D", "[redacted]")
	s = strings.ReplaceAll(s, "%5bredacted%5d", "[redacted]")
	return s
}

// redactedQueryKeys are matched case-insensitively. The list covers credentials
// that can appear in a Referer, an OIDC redirect or a download URL.
var redactedQueryKeys = map[string]struct{}{
	"token":         {},
	"key":           {},
	"password":      {},
	"passwd":        {},
	"csrf":          {},
	"code":          {},
	"state":         {},
	"access_token":  {},
	"refresh_token": {},
	"id_token":      {},
	"secret":        {},
	"signature":     {},
	"sig":           {},
	"api_key":       {},
	"apikey":        {},
	"credential":    {},
	"credentials":   {},
	"session":       {},
}

func redactQuery(u *url.URL) {
	if u.RawQuery == "" {
		return
	}
	values, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		u.RawQuery = redactQuerySegments(u.RawQuery)
		return
	}
	changed := false
	for key := range values {
		if _, ok := redactedQueryKeys[strings.ToLower(key)]; ok {
			values[key] = []string{"[redacted]"}
			changed = true
		}
	}
	if changed {
		u.RawQuery = values.Encode()
	}
}

// redactQuerySegments is the fallback for a malformed query: it rewrites only
// the sensitive key/value pairs and leaves the rest untouched.
func redactQuerySegments(raw string) string {
	segments := strings.Split(raw, "&")
	for i, segment := range segments {
		key := segment
		if idx := strings.IndexByte(key, '='); idx >= 0 {
			key = key[:idx]
		}
		decoded, err := url.QueryUnescape(key)
		if err != nil {
			continue
		}
		if _, ok := redactedQueryKeys[strings.ToLower(decoded)]; ok {
			segments[i] = decoded + "=[redacted]"
		}
	}
	return strings.Join(segments, "&")
}
