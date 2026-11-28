package mail

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/textproto"
	"regexp"
	"strings"
	"unicode/utf8"

	gomail "github.com/wneessen/go-mail"
)

// R3 email templates. The catalog is closed; these are the only templates the
// renderer and enqueue path accept.
const (
	TemplateAccountCreated  = "account_created"
	TemplateEmailChanged    = "email_changed"
	TemplatePasswordReset   = "password_reset"
	TemplatePasswordChanged = "password_changed"
	TemplateLinkRotated     = "link_rotated"
	TemplateAccountDisabled = "account_disabled"
	TemplateAccountEnabled  = "account_enabled"
	TemplateArtifactUpdated = "artifact_updated"
	TemplateRunFailed       = "run_failed"
)

// Retired template names. They stay as constants so older call sites still
// compile, but Enqueue skips them and the renderer does not know them.
const (
	// Deprecated: retired in R3.
	TemplateInvite = "invite"
	// Deprecated: retired in R3.
	TemplateReset = "reset"
	// Deprecated: retired in R3.
	TemplateLinkBlocked = "link_blocked"
	// Deprecated: retired in R3.
	TemplateLinkUnblocked = "link_unblocked"
	// Deprecated: retired in R3.
	TemplateLinkExpiring = "link_expiring"
	// Deprecated: retired in R3.
	TemplateWeeklyDigest = "weekly_digest"
	// Deprecated: retired in R3.
	TemplateNodeDiff = "node_diff"
)

var AllTemplates = []string{
	TemplateAccountCreated,
	TemplateEmailChanged,
	TemplatePasswordReset,
	TemplatePasswordChanged,
	TemplateLinkRotated,
	TemplateAccountDisabled,
	TemplateAccountEnabled,
	TemplateArtifactUpdated,
	TemplateRunFailed,
}

// Security templates can never be disabled and are not blocked by the
// per-user quota or hard-bounce suppression.
var securityTemplates = map[string]struct{}{
	TemplateAccountCreated:  {},
	TemplateEmailChanged:    {},
	TemplatePasswordReset:   {},
	TemplatePasswordChanged: {},
	TemplateLinkRotated:     {},
	TemplateAccountDisabled: {},
	TemplateAccountEnabled:  {},
}

var nonSecurityTemplates = map[string]struct{}{
	TemplateArtifactUpdated: {},
	TemplateRunFailed:       {},
}

var retiredTemplates = map[string]struct{}{
	TemplateInvite:        {},
	TemplateReset:         {},
	TemplateLinkBlocked:   {},
	TemplateLinkUnblocked: {},
	TemplateLinkExpiring:  {},
	TemplateWeeklyDigest:  {},
	TemplateNodeDiff:      {},
}

// IsKnownTemplate reports whether name belongs to the R3 catalog.
func IsKnownTemplate(name string) bool {
	name = strings.TrimSpace(name)
	if _, ok := securityTemplates[name]; ok {
		return true
	}
	_, ok := nonSecurityTemplates[name]
	return ok
}

// IsRetiredTemplate reports whether name belonged to an earlier catalog and
// must no longer be queued or rendered.
func IsRetiredTemplate(name string) bool {
	_, ok := retiredTemplates[strings.TrimSpace(name)]
	return ok
}

// IsSecurityTemplate reports whether a template is account-security mail.
// Only the seven R3 security templates return true; unknown names do not.
func IsSecurityTemplate(template string) bool {
	_, ok := securityTemplates[strings.TrimSpace(template)]
	return ok
}

// Templates returns a copy of the R3 template catalog.
func Templates() []string {
	out := make([]string, len(AllTemplates))
	copy(out, AllTemplates)
	return out
}

// last_error values written when a suppressed recipient stops delivery.
const (
	SuppressedError = "recipient_suppressed"
	// Deprecated: security mail is never suppressed in R3.
	SuppressedSecurityError = "recipient_suppressed_security"
)

// SuppressionError returns the outbox last_error value for a suppressed
// recipient. Only artifact_updated can be suppressed in R3.
func SuppressionError(template string, security bool) string {
	return SuppressedError
}

// BounceKind is the persisted classification of an email bounce. The values
// match the email_bounces.kind CHECK constraint used by earlier releases.
type BounceKind string

const (
	// BounceKindHard means the recipient address does not exist or cannot
	// receive mail; the address is suppressed for artifact_updated.
	BounceKindHard BounceKind = "hard"
	// BounceKindSoft means a temporary failure; no suppression.
	BounceKindSoft BounceKind = "soft"
	// BounceKindMessage means the message was rejected for policy or content
	// reasons; no suppression.
	BounceKindMessage BounceKind = "message"
	// BounceKindDSN is kept for source compatibility with earlier releases.
	//
	// Deprecated: DSN ingestion was removed in R3.
	BounceKindDSN BounceKind = "dsn"
)

// BounceSource records where a bounce record came from.
type BounceSource string

const (
	// BounceSourceSMTP is a synchronous SMTP failure.
	BounceSourceSMTP BounceSource = "smtp"
	// Deprecated: DSN ingestion was removed in R3.
	BounceSourceDSN BounceSource = "dsn"
	// BounceSourceManual is an administrator-created record.
	BounceSourceManual BounceSource = "manual"
)

// SMTP command stages used in SMTPClassification.Reason.
const (
	smtpStageMailFrom = "mail_from"
	smtpStageRcpt     = "rcpt"
	smtpStageData     = "data"
	smtpStageReset    = "reset"
	smtpStageConn     = "conn"
	smtpStageAuth     = "auth"
	smtpStageDial     = "dial"
	smtpStageDNS      = "dns"
	smtpStageTLS      = "tls"
	smtpStageNetwork  = "network"
	smtpStageContext  = "context"
	smtpStageLocal    = "local"
	smtpStageUnknown  = "unknown"
)

// SMTPClassification is the conservative classification of a synchronous
// SMTP delivery failure.
//
// Reason uses the stable form "<stage>:<decision>", where stage is one of
// mail_from, rcpt, data, reset, conn, auth, dial, dns, tls, network, context,
// local or unknown, and decision is one of hard_mailbox_unavailable,
// hard_recipient_rejected, message_rejected, soft_temporary, environment or
// unclassified. Code and EnhancedStatus are zero/empty when the failure did
// not come from an SMTP response.
type SMTPClassification struct {
	Kind           BounceKind
	Suppress       bool
	Code           int
	EnhancedStatus string
	Reason         string
}

// EnvironmentFailure reports whether the classification describes a local
// configuration or environment problem (authentication, connection, TLS, DNS
// or a local client failure) rather than an SMTP rejection of the message or
// recipient. Environment failures must never create a suppression.
func (c SMTPClassification) EnvironmentFailure() bool {
	return strings.HasSuffix(c.Reason, ":environment")
}

// ClassifySMTP classifies a synchronous SMTP send error.
//
// It only inspects the SMTP command stage, the SMTP code and the enhanced
// status code. Error text is not used for keyword matching. Errors from other
// sources (connection, TLS, DNS, authentication) are reported as environment
// failures with no suppression; unrecognised errors fall back to
// BounceKindMessage with no suppression.
//
// Rules:
//   - 5xx at RCPT with enhanced 5.1.x or 5.2.1: hard, suppress.
//   - 5xx at RCPT without enhanced status but code 550/551/553: hard, suppress.
//   - Any other 5xx: message rejection, no suppression.
//   - 4xx (including 421): soft, no suppression.
//   - Authentication/connection/TLS/DNS failures: environment, no suppression.
//
// A nil error yields the zero value; callers must not treat it as a bounce.
func ClassifySMTP(err error) SMTPClassification {
	if err == nil {
		return SMTPClassification{}
	}

	var sendErr *gomail.SendError
	if errors.As(err, &sendErr) && sendErr != nil {
		return classifySendError(sendErr)
	}

	var protoErr *textproto.Error
	if errors.As(err, &protoErr) && protoErr != nil {
		return classifyDialError(protoErr)
	}

	if errors.Is(err, context.DeadlineExceeded) {
		return smtpSoft(smtpStageNetwork, 0)
	}
	if errors.Is(err, context.Canceled) {
		return smtpEnvironment(smtpStageContext, 0)
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return smtpEnvironment(smtpStageDNS, 0)
	}
	if isTLSError(err) {
		return smtpEnvironment(smtpStageTLS, 0)
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return smtpSoft(smtpStageNetwork, 0)
		}
		return smtpEnvironment(smtpStageConn, 0)
	}

	return SMTPClassification{
		Kind:   BounceKindMessage,
		Reason: smtpStageUnknown + ":unclassified",
	}
}

func classifySendError(e *gomail.SendError) SMTPClassification {
	stage := smtpStageFromReason(e.Reason)
	code := e.ErrorCode()
	enhanced := strings.TrimSpace(e.EnhancedStatusCode())

	switch {
	case code >= 500:
		if stage == smtpStageRcpt && isHardRCPTFailure(code, enhanced) {
			decision := "hard_mailbox_unavailable"
			if enhanced == "" {
				decision = "hard_recipient_rejected"
			}
			return SMTPClassification{
				Kind:           BounceKindHard,
				Suppress:       true,
				Code:           code,
				EnhancedStatus: enhanced,
				Reason:         stage + ":" + decision,
			}
		}
		return SMTPClassification{
			Kind:           BounceKindMessage,
			Code:           code,
			EnhancedStatus: enhanced,
			Reason:         stage + ":message_rejected",
		}
	case code >= 400:
		return SMTPClassification{
			Kind:           BounceKindSoft,
			Code:           code,
			EnhancedStatus: enhanced,
			Reason:         stage + ":soft_temporary",
		}
	default:
		// go-mail generated the failure itself (connection check, local write,
		// unknown reason); this is not an SMTP rejection of the recipient.
		return smtpEnvironment(stage, code)
	}
}

// isHardRCPTFailure implements the conservative hard-bounce rules for the RCPT
// stage: an explicit mailbox-unavailable enhanced status, or one of the
// classic permanent recipient codes without an enhanced status.
func isHardRCPTFailure(code int, enhanced string) bool {
	if strings.HasPrefix(enhanced, "5.1.") || enhanced == "5.2.1" {
		return true
	}
	if enhanced == "" {
		switch code {
		case 550, 551, 553:
			return true
		}
	}
	return false
}

func smtpStageFromReason(reason gomail.SendErrReason) string {
	switch reason {
	case gomail.ErrSMTPMailFrom:
		return smtpStageMailFrom
	case gomail.ErrSMTPRcptTo:
		return smtpStageRcpt
	case gomail.ErrSMTPData, gomail.ErrSMTPDataClose:
		return smtpStageData
	case gomail.ErrSMTPReset:
		return smtpStageReset
	case gomail.ErrConnCheck:
		return smtpStageConn
	case gomail.ErrGetSender, gomail.ErrGetRcpts, gomail.ErrWriteContent, gomail.ErrNoUnencoded:
		return smtpStageLocal
	default:
		return smtpStageUnknown
	}
}

// classifyDialError classifies an SMTP response that was not associated with
// a MAIL/RCPT/DATA stage by go-mail. These come from the connection handshake
// (EHLO, STARTTLS, AUTH) and are configuration/environment failures.
func classifyDialError(e *textproto.Error) SMTPClassification {
	code := e.Code
	switch {
	case isAuthFailureCode(code):
		return smtpEnvironment(smtpStageAuth, code)
	case code >= 500:
		return smtpEnvironment(smtpStageDial, code)
	case code >= 400:
		return smtpSoft(smtpStageDial, code)
	default:
		return smtpEnvironment(smtpStageDial, code)
	}
}

// isAuthFailureCode reports the SMTP AUTH-related permanent codes from
// RFC 4954. Classification is code-based, not text-based.
func isAuthFailureCode(code int) bool {
	switch code {
	case 530, 534, 535, 538:
		return true
	}
	return false
}

func smtpEnvironment(stage string, code int) SMTPClassification {
	return SMTPClassification{
		Kind:   BounceKindMessage,
		Code:   code,
		Reason: stage + ":environment",
	}
}

func smtpSoft(stage string, code int) SMTPClassification {
	return SMTPClassification{
		Kind:   BounceKindSoft,
		Code:   code,
		Reason: stage + ":soft_temporary",
	}
}

func isTLSError(err error) bool {
	var recordErr tls.RecordHeaderError
	if errors.As(err, &recordErr) {
		return true
	}
	var verifyErr *tls.CertificateVerificationError
	if errors.As(err, &verifyErr) {
		return true
	}
	var unknownAuthority x509.UnknownAuthorityError
	if errors.As(err, &unknownAuthority) {
		return true
	}
	var hostnameErr x509.HostnameError
	if errors.As(err, &hostnameErr) {
		return true
	}
	var certInvalid x509.CertificateInvalidError
	if errors.As(err, &certInvalid) {
		return true
	}
	var systemRoots x509.SystemRootsError
	if errors.As(err, &systemRoots) {
		return true
	}
	return false
}

// FailureCategory maps an SMTP classification to the stable failure category
// written to email_outbox.last_error and shown to administrators.
func FailureCategory(cls SMTPClassification) string {
	if cls.EnvironmentFailure() {
		switch {
		case strings.HasPrefix(cls.Reason, smtpStageAuth+":"):
			return "smtp_auth"
		case strings.HasPrefix(cls.Reason, smtpStageContext+":"):
			return "timeout"
		default:
			return "smtp_unavailable"
		}
	}
	switch cls.Kind {
	case BounceKindHard:
		return "hard_bounce"
	case BounceKindSoft:
		if strings.HasPrefix(cls.Reason, smtpStageNetwork+":") {
			return "timeout"
		}
		return "smtp_temporary"
	case BounceKindMessage:
		if strings.HasSuffix(cls.Reason, ":message_rejected") {
			return "message_rejected"
		}
		return "send_failed"
	default:
		return "send_failed"
	}
}

// failureLastError stores a fixed category plus a short, sanitized SMTP
// summary. The raw diagnostic never enters logs.
func failureLastError(cls SMTPClassification, senderKind string, err error) string {
	category := FailureCategory(cls)
	if senderKind == "file" {
		category = "file_write"
	}
	detail := ""
	if err != nil {
		detail = sanitizeFailureText(err.Error())
	}
	if detail == "" || detail == category {
		return category
	}
	return category + ": " + detail
}

func metricFailureReason(reason string) string {
	switch reason {
	case SuppressedError:
		return "suppressed"
	case "smtp_auth", "smtp_unavailable", "timeout", "rate_limited":
		return "smtp_config"
	default:
		return "permanent"
	}
}

func normalizeEmailAddress(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

var secretPattern = regexp.MustCompile(`(?i)\b(token|password|passwd|secret|api[_-]?key)=([^&\s]+)`)
var authHeaderPattern = regexp.MustCompile(`(?i)\bauthorization\s*[:=]\s*\S+`)

// sanitizeFailureText makes an SMTP diagnostic safe for the failed list:
// single line, redacted credentials, and bounded length.
func sanitizeFailureText(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	raw = strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(raw)
	raw = secretPattern.ReplaceAllString(raw, `$1=[redacted]`)
	raw = authHeaderPattern.ReplaceAllString(raw, "authorization=[redacted]")
	return truncateUTF8(raw, 512)
}

// Payload keys that must never reach email_outbox. Tokens and passwords are
// delivered out of band in R3, so retaining them in a failed payload would
var sensitivePayloadKeys = map[string]struct{}{
	"password":           {},
	"initial_password":   {},
	"new_password":       {},
	"old_password":       {},
	"temp_password":      {},
	"temporary_password": {},
	"random_password":    {},
	"reset_password":     {},
	"token":              {},
	"reset_token":        {},
	"invite_token":       {},
	"link_token":         {},
	"access_token":       {},
	"secret":             {},
	"client_secret":      {},
	"cookie":             {},
	"old_email":          {},
	"invite_url":         {},
	"reset_url":          {},
}

func sensitivePayloadKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if _, ok := sensitivePayloadKeys[k]; ok {
		return true
	}
	return strings.Contains(k, "password") || strings.Contains(k, "token")
}

func sanitizePayload(template string, payload map[string]any) map[string]any {
	out := make(map[string]any, len(payload))
	for key, value := range payload {
		if sensitivePayloadKey(key) {
			continue
		}
		lk := strings.ToLower(strings.TrimSpace(key))
		// link_rotated must not retain a token or any URL in the outbox.
		if template == TemplateLinkRotated && (strings.Contains(lk, "url") || strings.HasSuffix(lk, "link")) {
			continue
		}
		if s, ok := value.(string); ok {
			if strings.Contains(lk, "error") || strings.Contains(lk, "reason") {
				value = sanitizeFailureText(s)
			}
		}
		out[key] = value
	}
	return out
}

func truncateUTF8(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	s = s[:max]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
