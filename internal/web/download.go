package web

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"jms2c/internal/artifact"
	"jms2c/internal/audit"
	"jms2c/internal/auth"
	"jms2c/internal/link"
	"jms2c/internal/store"
)

const (
	downloadStorageRetryAfter = 30

	maxDownloadTokenLen = 512
	maxDownloadSlugLen  = 128

	defaultDownloadPerMinute        = 60
	defaultInvalidTokenPerMinute    = 30
	maxDownloadRangeHeaderAuditSize = 128
)

// handleDownload serves GET /d/{token}/{slug} for the R3 single-token model.
// Only u{userID}.{version}.{hmac} tokens are accepted; legacy l... tokens are
// indistinguishable from any other invalid token and return 404.
func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	metricArtifact := ""
	metricResult := "denied"
	metricReason := "other"
	rateLimited := false
	var servedBytes int64
	defer func() {
		s.observeDownloadMetrics(metricArtifact, metricResult, metricReason, rateLimited, time.Since(start).Seconds(), servedBytes)
	}()

	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	// Path: /d/{token}/{slug}
	p := strings.TrimPrefix(r.URL.Path, "/d/")
	parts := strings.SplitN(p, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		s.auditDownloadDenied(r, nil, "", "invalid_path")
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	token, slug := parts[0], parts[1]
	if len(token) > maxDownloadTokenLen || len(slug) > maxDownloadSlugLen {
		// Reject oversized identifiers before the limiter, the database or an
		// audit target sees them.
		s.auditDownloadDenied(r, nil, "", "invalid_path")
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}

	// A signature-valid token is limited by token digest; everything else is
	// limited by client IP so scanning cannot burn a legitimate token budget.
	signatureValid := false
	if s.deps.Links != nil {
		if _, _, ok := s.deps.Links.Parse(token); ok {
			signatureValid = true
		}
	}
	if allowed, retryAfter := s.downloadRateLimit(r, token, signatureValid); !allowed {
		rateLimited = true
		metricReason = ""
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
		if s.deps.Metrics != nil {
			s.deps.Metrics.ObserveDownloadRateLimited()
		}
		// 429 stays in the access log only; auditFinalize skips it.
		http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
		return
	}

	ctx := r.Context()
	user, art, err := s.singleLinks().ValidateUserTokenForDownload(ctx, token, slug)
	if err != nil {
		reason := downloadDeniedReason(err)
		auditUser := user
		if auditUser == nil && signatureValid {
			auditUser = s.downloadAuditUser(ctx, token)
		}
		if !isExpectedDownloadDenial(err) {
			s.deps.Log.Error("validate download token", slog.String("reason", reason), slog.Any("error", err))
		}
		metricReason = reason
		s.auditDownloadDenied(r, auditUser, slug, reason)
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	metricArtifact = slug

	version, err := s.deps.Store.Artifacts().CurrentVersion(ctx, art.ID)
	if err != nil || version == nil {
		metricReason = "artifact_not_found"
		s.auditDownloadDenied(r, user, slug, "artifact_not_found")
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}

	modtime := time.Unix(version.CreatedAt, 0)
	etag := `"` + version.SHA256 + `"`

	// Conditional requests are answered from database metadata only: no store
	// lookup, no object store open and no key audit row (304 is access-log only).
	if downloadNotModified(r, etag, modtime) {
		skipRequestAudit(r)
		writeDownloadValidatorHeaders(w, etag, modtime)
		w.Header().Set("Cache-Control", "private, no-cache")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if sui := version.SubscriptionUserinfo(); sui != "" {
			w.Header().Set("subscription-userinfo", sui)
		}
		w.WriteHeader(http.StatusNotModified)
		metricResult = "not_modified"
		metricReason = ""
		return
	}

	rangeDecision := downloadRangeDecision{}
	rangeHeader := strings.TrimSpace(r.Header.Get("Range"))
	if ifRangeAllows(r, etag, modtime) {
		rangeDecision = parseSingleRange(rangeHeader, version.Size)
	}
	if rangeDecision.unsatisfiable {
		writeDownloadValidatorHeaders(w, etag, modtime)
		w.Header().Set("Accept-Ranges", "bytes")
		w.Header().Set("Content-Range", unsatisfiedRangeHeader(version.Size))
		metricReason = "range_not_satisfiable"
		s.auditDownloadDenied(r, user, slug, "range_not_satisfiable")
		http.Error(w, "Requested Range Not Satisfiable", http.StatusRequestedRangeNotSatisfiable)
		return
	}

	offset, length := int64(-1), int64(-1)
	status := http.StatusOK
	contentLength := version.Size
	auditRange := ""
	if rangeDecision.partial {
		offset = rangeDecision.r.start
		length = rangeDecision.r.length
		status = http.StatusPartialContent
		contentLength = length
		auditRange = contentRangeHeader(offset, length, version.Size)
	}

	reader, err := s.deps.Artifacts.OpenVersionRange(ctx, version, offset, length)
	if err != nil {
		s.deps.Log.Error("download storage open failed", slog.String("artifact", slug), slog.Any("error", err))
		if errors.Is(err, artifact.ErrNotFound) {
			metricReason = "storage_missing"
			s.auditDownloadDenied(r, user, slug, "storage_missing")
			s.renderError(w, r, http.StatusNotFound, "Not Found")
			return
		}
		metricResult = "denied"
		metricReason = "storage_unavailable"
		w.Header().Set("Retry-After", strconv.Itoa(downloadStorageRetryAfter))
		s.auditDownloadFailed(r, user, slug, &version.ID, 0, "", "storage_unavailable")
		s.renderError(w, r, http.StatusServiceUnavailable, "Service Unavailable")
		return
	}

	setDownloadHeaders(w, art, version, etag, modtime)
	w.Header().Set("Accept-Ranges", "bytes")
	if status == http.StatusPartialContent {
		w.Header().Set("Content-Range", contentRangeHeader(offset, length, version.Size))
	}
	w.Header().Set("Content-Length", strconv.FormatInt(contentLength, 10))
	w.WriteHeader(status)

	written, copyErr := io.CopyN(w, reader, contentLength)
	_ = reader.Close()
	servedBytes = written

	if copyErr != nil {
		s.deps.Log.Error("download stream aborted",
			slog.String("artifact", slug),
			slog.Int64("written", written),
			slog.Int64("expected", contentLength),
			slog.Any("error", copyErr))
		// The client may already have closed the connection; keep the audit
		// write alive with a non-canceled context.
		auditReq := r.Clone(context.WithoutCancel(r.Context()))
		s.auditDownloadFailed(auditReq, user, slug, &version.ID, written, auditRange, "stream_failed")
		metricResult = "denied"
		metricReason = "other"
		// Headers are already on the wire; write the failed row explicitly and
		// close the connection so a truncated body is never mistaken for success.
		s.finalizeAudit(w, auditReq, http.StatusInternalServerError)
		panic(http.ErrAbortHandler)
	}

	s.auditDownloadSuccess(r, user, slug, &version.ID, written, auditRange)
	metricResult = "ok"
	metricReason = ""
}

// downloadRateLimit applies the per-token and per-IP limits from
func (s *Server) downloadRateLimit(r *http.Request, token string, signatureValid bool) (bool, time.Duration) {
	if s.limiter == nil {
		return true, 0
	}
	if signatureValid {
		limit := s.deps.Config.Security.RateLimit.Download.PerTokenPerMinute
		if limit <= 0 {
			limit = defaultDownloadPerMinute
		}
		return s.limiter.Allow("dl:"+auth.HashKey(token), limit, time.Minute)
	}
	limit := s.deps.Config.Security.RateLimit.InvalidToken.PerIPPerMinute
	if limit <= 0 {
		limit = defaultInvalidTokenPerMinute
	}
	ip, _ := s.clientIP(r)
	return s.limiter.Allow("dl-invalid:"+auth.HashKey(ip), limit, time.Minute)
}

// downloadDeniedReason maps a validation error to the audit vocabulary. The
// HTTP response is always the same 404.
func downloadDeniedReason(err error) string {
	switch {
	case errors.Is(err, link.ErrAccountInactive):
		return "account_inactive"
	case errors.Is(err, link.ErrArtifactNotFound):
		return "artifact_not_found"
	case errors.Is(err, link.ErrStaleToken), errors.Is(err, link.ErrInvalidToken):
		return "invalid_token"
	default:
		return "invalid_token"
	}
}

func isExpectedDownloadDenial(err error) bool {
	return errors.Is(err, link.ErrAccountInactive) ||
		errors.Is(err, link.ErrArtifactNotFound) ||
		errors.Is(err, link.ErrStaleToken) ||
		errors.Is(err, link.ErrInvalidToken)
}

// downloadAuditUser resolves the actor for a denied request only after the
// token signature was verified. It is never used for authorization.
func (s *Server) downloadAuditUser(ctx context.Context, token string) *store.User {
	if s.deps.Links == nil || s.deps.Store == nil {
		return nil
	}
	userID, _, ok := s.deps.Links.Parse(token)
	if !ok {
		return nil
	}
	user, err := s.deps.Store.Users().GetByIDAny(ctx, userID)
	if err != nil {
		return nil
	}
	return user
}

func (s *Server) auditDownloadDenied(r *http.Request, user *store.User, slug, reason string) {
	entry := audit.EntryFromContext(r.Context())
	if entry == nil {
		return
	}
	boundedSlug := clampHeaderValue(strings.TrimSpace(slug), maxDownloadSlugLen)
	if user != nil {
		setAuditActor(entry, user)
	} else {
		entry.SetActor(nil, "anonymous", "", "")
	}
	entry.SetType(audit.EventDownloadDenied).
		SetResult(audit.ResultDenied).
		SetReason(reason).
		SetTarget("artifact", boundedSlug, boundedSlug).
		SetBusiness("slug", boundedSlug)
}

func (s *Server) auditDownloadSuccess(r *http.Request, user *store.User, slug string, versionID *int64, bytes int64, rangeText string) {
	s.auditDownloadResult(r, user, slug, versionID, bytes, rangeText,
		audit.EventDownloadSuccess, audit.ResultSuccess, "")
}

func (s *Server) auditDownloadFailed(r *http.Request, user *store.User, slug string, versionID *int64,
	bytes int64, rangeText, reason string) {
	s.auditDownloadResult(r, user, slug, versionID, bytes, rangeText,
		audit.EventDownloadFailed, audit.ResultFailure, reason)
}

func (s *Server) auditDownloadResult(r *http.Request, user *store.User, slug string, versionID *int64,
	bytes int64, rangeText, event, result, reason string) {
	entry := audit.EntryFromContext(r.Context())
	if entry == nil {
		return
	}
	boundedSlug := clampHeaderValue(strings.TrimSpace(slug), maxDownloadSlugLen)
	if user != nil {
		setAuditActor(entry, user)
	} else {
		entry.SetActor(nil, "anonymous", "", "")
	}
	entry.SetType(event).
		SetResult(result).
		SetTarget("artifact", boundedSlug, boundedSlug).
		SetBusiness("slug", boundedSlug).
		SetBusiness("bytes", bytes).
		SetBusiness("range", clampHeaderValue(rangeText, maxDownloadRangeHeaderAuditSize))
	if versionID != nil {
		entry.SetBusiness("version_id", *versionID)
	}
	if reason != "" {
		entry.SetReason(reason)
	}
}

// observeDownloadMetrics records one download request exactly once. Rate-limit
// rejections have their own counter and are not given a denied reason.
func (s *Server) observeDownloadMetrics(slug, result, reason string, rateLimited bool, seconds float64, bytes int64) {
	if s.deps.Metrics == nil {
		return
	}
	s.deps.Metrics.ObserveDownload(slug, result, seconds, bytes)
	if result == "denied" && !rateLimited {
		if reason == "" {
			reason = "other"
		}
		s.deps.Metrics.ObserveDownloadDenied(reason)
	}
}

// setDownloadHeaders writes the R3 download header set.
func setDownloadHeaders(w http.ResponseWriter, art *store.Artifact, version *store.ArtifactVersion, etag string, modtime time.Time) {
	contentType := art.ContentType
	if contentType == "" {
		contentType = mime.TypeByExtension(path.Ext(art.Filename))
	}
	if contentType != "" {
		w.Header().Set("Content-Type", contentType)
	}
	disposition := mime.FormatMediaType("attachment", map[string]string{"filename": path.Base(art.Filename)})
	if disposition == "" {
		disposition = "attachment"
	}
	w.Header().Set("Content-Disposition", disposition)
	writeDownloadValidatorHeaders(w, etag, modtime)
	w.Header().Set("Cache-Control", "private, no-cache")
	if sui := version.SubscriptionUserinfo(); sui != "" {
		w.Header().Set("subscription-userinfo", sui)
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

func writeDownloadValidatorHeaders(w http.ResponseWriter, etag string, modtime time.Time) {
	w.Header().Set("ETag", etag)
	w.Header().Set("Last-Modified", modtime.UTC().Format(http.TimeFormat))
}

func clampHeaderValue(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return strings.ToValidUTF8(s[:max], "")
}
