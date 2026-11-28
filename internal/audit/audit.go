// Package audit provides IP hashing and audit/download recording.
package audit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"jms2c/internal/config"
	"jms2c/internal/store"
)

const (
	maxUserAgentLen = 1024
	maxRefererLen   = 1024
	maxExtraJSONLen = 4096
)

// Recorder handles IP resolution, hashing, and writes audit/download records.
type Recorder struct {
	st         *store.Store
	cfg        *config.Config
	privacyKey []byte
	clock      func() int64
	blobStore  *BlobStore

	obsMu sync.RWMutex
	obs   Observer
}

// New returns a Recorder backed by st and cfg. privacyKey must be non-empty.
func New(st *store.Store, cfg *config.Config, privacyKey []byte) *Recorder {
	return &Recorder{
		st:         st,
		cfg:        cfg,
		privacyKey: privacyKey,
		clock:      func() int64 { return time.Now().Unix() },
	}
}

// ClientIP returns the client IP. It uses RemoteAddr by default and only
// trusts X-Forwarded-For when the peer is in server.trusted_proxies.
func (r *Recorder) ClientIP(req *http.Request) string {
	raw, _ := r.clientIPWithSource(req)
	return raw
}

// ClientIPSource returns the client IP and whether it came from RemoteAddr
// ("remote") or a trusted X-Forwarded-For header ("xff").
func (r *Recorder) ClientIPSource(req *http.Request) (string, string) {
	if req == nil {
		return "", "remote"
	}
	return r.clientIPWithSource(req)
}

func (r *Recorder) clientIPWithSource(req *http.Request) (string, string) {
	raw := stripPort(req.RemoteAddr)
	if !r.isTrusted(raw) {
		return raw, "remote"
	}
	xff := req.Header.Get("X-Forwarded-For")
	if xff == "" {
		return raw, "remote"
	}
	parts := strings.Split(xff, ",")
	candidate := strings.TrimSpace(parts[0])
	if net.ParseIP(candidate) != nil {
		return candidate, "xff"
	}
	return raw, "remote"
}

// HashIP returns the HMAC-SHA256 hex hash of ip using the privacy key.
func (r *Recorder) HashIP(ip string) string {
	mac := hmac.New(sha256.New, r.privacyKey)
	mac.Write([]byte(ip))
	return hex.EncodeToString(mac.Sum(nil))
}

// RequestIdentity returns the resolved raw IP and its hash.
func (r *Recorder) RequestIdentity(req *http.Request) (rawIP, ipHash string) {
	rawIP, ipHash, _ = r.RequestIdentityWithSource(req)
	return rawIP, ipHash
}

// RequestIdentityWithSource also reports whether the IP came from RemoteAddr
// ("remote") or a trusted X-Forwarded-For header ("xff").
func (r *Recorder) RequestIdentityWithSource(req *http.Request) (rawIP, ipHash, source string) {
	rawIP, source = r.clientIPWithSource(req)
	ipHash = r.HashIP(rawIP)
	return rawIP, ipHash, source
}

// Record writes an audit event. detail is encoded as JSON; nil becomes empty.
func (r *Recorder) Record(ctx context.Context, actorID *int64, actorRole, action, targetType, targetID string, detail any, rawIP, ipHash string) error {
	start := time.Now()
	var detailJSON string
	if detail != nil {
		b, err := json.Marshal(detail)
		if err != nil {
			r.observeWrite(start, err, 0)
			return err
		}
		detailJSON = string(b)
	}

	var ipRaw string
	if r.cfg.Security.StoreRawIP {
		ipRaw = rawIP
	}

	err := r.st.Audit().Insert(ctx, &store.AuditEvent{
		ActorID:    actorID,
		ActorRole:  actorRole,
		Action:     action,
		TargetType: targetType,
		TargetID:   targetID,
		DetailJSON: detailJSON,
		IPHash:     ipHash,
		IPRaw:      ipRaw,
		CreatedAt:  r.clock(),
	})
	written := 0
	if err == nil {
		written = len(detailJSON)
	}
	r.observeWrite(start, err, written)
	return err
}

// RecordDownload writes a download event, applying UA parsing, length limits,
// IP hashing and the raw-IP switch.
func (r *Recorder) RecordDownload(ctx context.Context, e *store.DownloadEvent) error {
	if e == nil {
		return nil
	}
	info := ParseUserAgent(e.UserAgent)
	if e.DeviceType == "" {
		e.DeviceType = info.DeviceType
	}
	if e.OSName == "" {
		e.OSName = info.OSName
	}
	if e.OSVersion == "" {
		e.OSVersion = info.OSVersion
	}
	if e.ClientName == "" {
		e.ClientName = info.ClientName
	}
	if e.ClientVersion == "" {
		e.ClientVersion = info.ClientVersion
	}
	if e.BrowserName == "" {
		e.BrowserName = info.BrowserName
	}
	if e.BrowserVersion == "" {
		e.BrowserVersion = info.BrowserVersion
	}
	e.UserAgent = clampText(e.UserAgent, maxUserAgentLen)
	e.Referer = clampText(e.Referer, maxRefererLen)
	if len(e.ExtraJSON) > maxExtraJSONLen {
		// Cutting JSON would leave invalid text; drop it instead.
		e.ExtraJSON = ""
	}
	if e.IPHash == "" && e.IPRaw != "" {
		e.IPHash = r.HashIP(e.IPRaw)
	}
	if !r.cfg.Security.StoreRawIP {
		e.IPRaw = ""
	}
	if e.CreatedAt == 0 {
		e.CreatedAt = r.clock()
	}
	return r.st.Downloads().Insert(ctx, e)
}

// WriteEntry validates e and appends one audit_logs row. It does not touch the
// legacy audit_events table.
func (r *Recorder) WriteEntry(ctx context.Context, e *Entry) error {
	return r.writeEntry(ctx, nil, e)
}

// WriteEntryTx appends one audit_logs row inside tx. Key R3 mutations use it so
// the business write and its audit row commit or roll back together
func (r *Recorder) WriteEntryTx(ctx context.Context, tx *store.Tx, e *Entry) error {
	if tx == nil {
		return r.WriteEntry(ctx, e)
	}
	return r.writeEntry(ctx, tx, e)
}

func (r *Recorder) writeEntry(ctx context.Context, tx *store.Tx, e *Entry) (err error) {
	start := time.Now()
	written := 0
	defer func() { r.observeWrite(start, err, written) }()

	if e == nil {
		return errors.New("audit: nil entry")
	}
	if r == nil || r.st == nil {
		return errors.New("audit: recorder has no store")
	}
	if err := e.Validate(); err != nil {
		return err
	}

	if e.AuditLog.CreatedAt == 0 {
		e.AuditLog.CreatedAt = r.clock()
	}
	if strings.TrimSpace(e.AuditLog.Source) == "" {
		e.AuditLog.Source = "web"
	}
	if strings.TrimSpace(e.AuditLog.Result) == "" {
		e.AuditLog.Result = ResultOK
	}

	detail, err := e.DetailJSON()
	if err != nil {
		return fmt.Errorf("audit: encode detail: %w", err)
	}
	e.AuditLog.DetailJSON = detail

	if tx != nil {
		if _, err := tx.AuditLogs().Create(ctx, &e.AuditLog); err != nil {
			return fmt.Errorf("audit: write entry: %w", err)
		}
	} else if _, err := r.st.AuditLogs().Create(ctx, &e.AuditLog); err != nil {
		return fmt.Errorf("audit: write entry: %w", err)
	}
	written = len(detail)
	return nil
}

func clampText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return strings.ToValidUTF8(s[:max], "")
}

func (r *Recorder) isTrusted(addr string) bool {
	ip := net.ParseIP(addr)
	if ip == nil {
		return false
	}
	for _, cidr := range r.cfg.Server.TrustedProxies {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func stripPort(addr string) string {
	ip, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return ip
}
