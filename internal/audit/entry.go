package audit

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"jms2c/internal/logger"
	"jms2c/internal/store"
)

// capped per body; the whole detail_json is capped at 64KB.
const (
	maxDetailJSONLen = 64 * 1024
	maxDetailBodyLen = 16 * 1024

	maxEntryUserAgentLen      = 4 * 1024
	maxEntryRefererLen        = 4 * 1024
	maxEntryAcceptLanguageLen = 4 * 1024
	maxEntryPathLen           = 2 * 1024
	maxEntryQueryLen          = 4 * 1024
	maxEntryErrorLen          = 8 * 1024

	maxEntryHostLen        = 255
	maxEntryContentTypeLen = 255
	maxEntryRequestIDLen   = 64
	maxEntryMethodLen      = 16
	maxEntryProtocolLen    = 16
	maxEntryTargetIDLen    = 255
	maxEntryTargetLabelLen = 255
	maxEntryActorNameLen   = 255
	maxEntryActorEmailLen  = 254
	maxEntryActorRoleLen   = 32
	maxEntryReasonLen      = 128
)

// ErrMissingAuditType is returned by Entry.Validate when audit_type is empty.
var ErrMissingAuditType = errors.New("audit: audit_type is required")

// Entry is the in-flight audit record for one request-response. It embeds the
// store row so handlers can read and write columns directly (for example
// e.ActorID); action parameters go through SetBusiness and DetailJSON.
type Entry struct {
	store.AuditLog
	detail entryDetail
}

type entryDetail struct {
	Request  detailRequest  `json:"request"`
	Response detailResponse `json:"response"`
	Business map[string]any `json:"business"`
}

type detailRequest struct {
	Params  map[string]any    `json:"params"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

type detailResponse struct {
	Headers  map[string]string `json:"headers"`
	Redirect string            `json:"redirect"`
	Body     string            `json:"body"`
}

type contextKey struct{}

// NewEntry builds an Entry from the request side of req. query is stored
// verbatim; callers decide whether to redact credential keys. Cookie and
// Authorization headers are never read.
func NewEntry(req *http.Request, requestID, ip, ipSource string) *Entry {
	e := &Entry{
		AuditLog: store.AuditLog{
			RequestID: clampText(requestID, maxEntryRequestIDLen),
			Source:    "web",
			IP:        ip,
			IPSource:  ipSource,
			Result:    ResultOK,
			CreatedAt: time.Now().Unix(),
		},
		detail: newEntryDetail(),
	}
	if req == nil {
		return e
	}

	e.Method = clampText(req.Method, maxEntryMethodLen)
	e.Protocol = clampText(req.Proto, maxEntryProtocolLen)
	e.Host = clampText(req.Host, maxEntryHostLen)
	if req.URL != nil {
		e.Path = clampText(req.URL.Path, maxEntryPathLen)
		e.Query = clampText(req.URL.RawQuery, maxEntryQueryLen)
	}
	e.RequestContentType = clampText(req.Header.Get("Content-Type"), maxEntryContentTypeLen)
	if req.ContentLength > 0 {
		e.RequestBytes = req.ContentLength
	}
	e.UserAgent = clampText(req.UserAgent(), maxEntryUserAgentLen)
	// A Referer can carry a download token in the path or credentials in the
	// query; redact before it is stored, then cap the row size.
	e.Referer = clampText(logger.RedactReferer(req.Referer()), maxEntryRefererLen)
	e.AcceptLanguage = clampText(req.Header.Get("Accept-Language"), maxEntryAcceptLanguageLen)
	return e
}

func newEntryDetail() entryDetail {
	return entryDetail{
		Request: detailRequest{
			Params:  map[string]any{},
			Headers: map[string]string{},
		},
		Response: detailResponse{
			Headers: map[string]string{},
		},
		Business: map[string]any{},
	}
}

// WithEntry stores e in ctx for middleware and handlers.
func WithEntry(ctx context.Context, e *Entry) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, contextKey{}, e)
}

// EntryFromContext returns the Entry stored by WithEntry, or nil.
func EntryFromContext(ctx context.Context) *Entry {
	if ctx == nil {
		return nil
	}
	e, _ := ctx.Value(contextKey{}).(*Entry)
	return e
}

// SetType sets audit_type.
func (e *Entry) SetType(auditType string) *Entry {
	e.AuditType = auditType
	return e
}

// SetSource sets source (web, cli, job, system).
func (e *Entry) SetSource(source string) *Entry {
	e.Source = source
	return e
}

// SetActor sets the actor columns. actorID is nil for anonymous/system actors.
func (e *Entry) SetActor(actorID *int64, role, name, email string) *Entry {
	e.ActorID = actorID
	e.ActorRole = clampText(role, maxEntryActorRoleLen)
	e.ActorName = clampText(name, maxEntryActorNameLen)
	e.ActorEmail = clampText(email, maxEntryActorEmailLen)
	return e
}

// SetTarget sets the target columns. Callers may pass user-controlled values
// (emails, artifact slugs, path segments), so both identifiers are capped.
func (e *Entry) SetTarget(targetType, targetID, targetLabel string) *Entry {
	e.TargetType = targetType
	e.TargetID = clampText(targetID, maxEntryTargetIDLen)
	e.TargetLabel = clampText(targetLabel, maxEntryTargetLabelLen)
	return e
}

// SetLinkID attributes the row to one user_links row. nil clears it.
func (e *Entry) SetLinkID(linkID *int64) *Entry {
	e.LinkID = linkID
	return e
}

// SetResult sets result. v0.9 rows use ok/denied/failed/skipped; R3 events use
// success/failure/denied (see ResultSuccess/ResultFailure/ResultDenied).
func (e *Entry) SetResult(result string) *Entry {
	e.Result = result
	return e
}

// SetReason sets the machine-readable reason.
func (e *Entry) SetReason(reason string) *Entry {
	e.Reason = clampText(reason, maxEntryReasonLen)
	return e
}

// SetError stores err.Error() in error, clamped to 8KB. A nil err clears it.
func (e *Entry) SetError(err error) *Entry {
	if err == nil {
		e.Error = ""
		return e
	}
	e.Error = clampText(err.Error(), maxEntryErrorLen)
	return e
}

// SetErrorMessage stores a raw error message, clamped to 8KB.
func (e *Entry) SetErrorMessage(msg string) *Entry {
	e.Error = clampText(msg, maxEntryErrorLen)
	return e
}

// SetDetail records one business field. It is the generic spelling of
// SetBusiness; both write detail_json.business.
func (e *Entry) SetDetail(key string, value any) *Entry {
	return e.SetBusiness(key, value)
}

// SetBusiness records one business field in detail_json.business.
func (e *Entry) SetBusiness(key string, value any) *Entry {
	if strings.TrimSpace(key) == "" {
		return e
	}
	if e.detail.Business == nil {
		e.detail.Business = map[string]any{}
	}
	e.detail.Business[key] = value
	return e
}

// SetRequestParams replaces detail_json.request.params.
func (e *Entry) SetRequestParams(params map[string]any) *Entry {
	if params == nil {
		params = map[string]any{}
	}
	e.detail.Request.Params = cloneAnyMap(params)
	return e
}

// SetRequestHeaders replaces detail_json.request.headers. Callers should pass
// only the header allowlist from the spec; credentials are never captured here.
func (e *Entry) SetRequestHeaders(headers map[string]string) *Entry {
	e.detail.Request.Headers = cloneStringMap(headers)
	return e
}

// SetRequestBody stores the textual request body, clamped to 16KB.
func (e *Entry) SetRequestBody(body string) *Entry {
	e.detail.Request.Body = clampText(body, maxDetailBodyLen)
	return e
}

// SetResponseHeaders replaces detail_json.response.headers.
func (e *Entry) SetResponseHeaders(headers map[string]string) *Entry {
	e.detail.Response.Headers = cloneStringMap(headers)
	return e
}

// SetResponseRedirect stores the Location value of a 3xx response. The value is
// redacted and capped: a redirect can echo a download token or a credential
// query parameter.
func (e *Entry) SetResponseRedirect(location string) *Entry {
	e.detail.Response.Redirect = clampText(logger.RedactReferer(location), maxEntryPathLen)
	return e
}

// SetResponseBody stores the textual response body, clamped to 16KB.
func (e *Entry) SetResponseBody(body string) *Entry {
	e.detail.Response.Body = clampText(body, maxDetailBodyLen)
	return e
}

// Finalize fills the response-side columns. Negative values are treated as 0.
func (e *Entry) Finalize(status int, responseBytes, durationMs int64) *Entry {
	if responseBytes < 0 {
		responseBytes = 0
	}
	if durationMs < 0 {
		durationMs = 0
	}
	e.StatusCode = status
	e.ResponseBytes = responseBytes
	e.DurationMs = durationMs
	return e
}

// Validate reports whether the entry is ready to be written. It also applies
// the storage limits to columns that middleware assigns directly, so a large
// client-controlled Host, Path or Request-ID can never create an oversized row.
func (e *Entry) Validate() error {
	if e == nil {
		return errors.New("audit: nil entry")
	}
	e.clampStoredFields()
	if strings.TrimSpace(e.AuditType) == "" {
		return ErrMissingAuditType
	}
	return nil
}

// clampStoredFields is the final guard for audit columns that bypass the
// setters (auditCapture overwrites Path and Query; auditFinalize overwrites
// ResponseContentType; test and CLI callers may assign fields directly).
func (e *Entry) clampStoredFields() {
	e.RequestID = clampText(e.RequestID, maxEntryRequestIDLen)
	e.Host = clampText(e.Host, maxEntryHostLen)
	e.Method = clampText(e.Method, maxEntryMethodLen)
	e.Protocol = clampText(e.Protocol, maxEntryProtocolLen)
	e.Path = clampText(e.Path, maxEntryPathLen)
	e.Query = clampText(e.Query, maxEntryQueryLen)
	e.RequestContentType = clampText(e.RequestContentType, maxEntryContentTypeLen)
	e.ResponseContentType = clampText(e.ResponseContentType, maxEntryContentTypeLen)
	e.UserAgent = clampText(e.UserAgent, maxEntryUserAgentLen)
	e.Referer = clampText(logger.RedactReferer(e.Referer), maxEntryRefererLen)
	e.AcceptLanguage = clampText(e.AcceptLanguage, maxEntryAcceptLanguageLen)
	e.Error = clampText(e.Error, maxEntryErrorLen)
	e.Reason = clampText(e.Reason, maxEntryReasonLen)
	e.TargetID = clampText(e.TargetID, maxEntryTargetIDLen)
	e.TargetLabel = clampText(e.TargetLabel, maxEntryTargetLabelLen)
	e.ActorRole = clampText(e.ActorRole, maxEntryActorRoleLen)
	e.ActorName = clampText(e.ActorName, maxEntryActorNameLen)
	e.ActorEmail = clampText(e.ActorEmail, maxEntryActorEmailLen)
}

// DetailJSON serializes detail_json. The result is at most 64KB: when it is
// larger, request.body is dropped, response.body is truncated, non-essential
// request headers are removed, and finally a truncation marker replaces the
func (e *Entry) DetailJSON() (string, error) {
	if e == nil {
		return "", errors.New("audit: nil entry")
	}

	d := e.detailSnapshot()
	raw, err := marshalEntryDetail(d)
	if err != nil {
		return "", err
	}
	originalSize := len(raw)
	if originalSize <= maxDetailJSONLen {
		return string(raw), nil
	}

	// 1. Drop request.body.
	if d.Request.Body != "" {
		d.Request.Body = ""
		raw, err = marshalEntryDetail(d)
		if err != nil {
			return "", err
		}
		if len(raw) <= maxDetailJSONLen {
			return string(raw), nil
		}
	}

	// 2. Truncate response.body to the largest prefix that fits.
	trimmed, ok, err := trimResponseBody(d)
	if err != nil {
		return "", err
	}
	if ok {
		return string(trimmed), nil
	}
	d.Response.Body = ""

	// 3. Drop non-essential request headers (keep the §6.2 allowlist).
	d.Request.Headers = essentialRequestHeaders(d.Request.Headers)
	raw, err = marshalEntryDetail(d)
	if err != nil {
		return "", err
	}
	if len(raw) <= maxDetailJSONLen {
		return string(raw), nil
	}

	// 4. Still too large: keep only a marker so the row stays valid JSON. Blob
	// references survive because dropping them would let GC delete bodies that
	marker, err := json.Marshal(struct {
		Truncated    bool             `json:"_truncated"`
		OriginalSize int              `json:"_original_size"`
		BlobRefs     []map[string]any `json:"blob_refs,omitempty"`
	}{Truncated: true, OriginalSize: originalSize, BlobRefs: extractBlobRefs(d.Business)})
	if err != nil {
		return "", err
	}
	return string(marker), nil
}

func (e *Entry) detailSnapshot() entryDetail {
	d := e.detail
	d.Request.Params = cloneAnyMap(d.Request.Params)
	d.Request.Headers = cloneStringMap(d.Request.Headers)
	d.Response.Headers = cloneStringMap(d.Response.Headers)
	d.Business = cloneAnyMap(d.Business)
	return d
}

func marshalEntryDetail(d entryDetail) ([]byte, error) {
	if d.Request.Params == nil {
		d.Request.Params = map[string]any{}
	}
	if d.Request.Headers == nil {
		d.Request.Headers = map[string]string{}
	}
	if d.Response.Headers == nil {
		d.Response.Headers = map[string]string{}
	}
	if d.Business == nil {
		d.Business = map[string]any{}
	}
	return json.Marshal(d)
}

func trimResponseBody(d entryDetail) ([]byte, bool, error) {
	body := d.Response.Body
	var best []byte
	bestLen := 0
	lo, hi := 0, len(body)
	for lo <= hi {
		mid := (lo + hi) / 2
		d.Response.Body = clampText(body, mid)
		raw, err := marshalEntryDetail(d)
		if err != nil {
			return nil, false, err
		}
		if len(raw) <= maxDetailJSONLen {
			best = raw
			bestLen = mid
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	d.Response.Body = clampText(body, bestLen)
	return best, best != nil, nil
}

// essentialRequestHeaders keeps the header allowlist from §6.2 of the spec.
func essentialRequestHeaders(headers map[string]string) map[string]string {
	keep := map[string]struct{}{
		"accept":            {},
		"accept-language":   {},
		"accept-encoding":   {},
		"content-type":      {},
		"content-length":    {},
		"range":             {},
		"if-none-match":     {},
		"if-modified-since": {},
		"x-forwarded-for":   {},
		"x-forwarded-host":  {},
		"x-forwarded-proto": {},
		"x-real-ip":         {},
	}
	filtered := make(map[string]string, len(headers))
	for k, v := range headers {
		if _, ok := keep[strings.ToLower(k)]; ok {
			filtered[k] = v
		}
	}
	return filtered
}

func cloneAnyMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
