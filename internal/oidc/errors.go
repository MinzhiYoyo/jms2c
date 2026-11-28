package oidc

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

// these into auth.oidc.denied / auth.oidc.failed audit details.
const (
	ReasonProviderUnknown    = "provider_unknown"
	ReasonStateInvalid       = "state_invalid"
	ReasonStateExpired       = "state_expired"
	ReasonStateReplayed      = "state_replayed"
	ReasonCookieMismatch     = "cookie_mismatch"
	ReasonCodeExchangeFailed = "code_exchange_failed"
	ReasonTokenInvalid       = "token_invalid"
	ReasonEmailUnverified    = "email_unverified"
	ReasonNoUser             = "no_user"
	ReasonUserInactive       = "user_inactive"
	ReasonIdentityConflict   = "identity_conflict"
	ReasonIssuerMismatch     = "issuer_mismatch"
	ReasonBindingRequired    = "binding_required"
	ReasonIdentityNotFound   = "identity_not_found"
	ReasonDiscoveryFailed    = "discovery_failed"
	ReasonConfigInvalid      = "config_invalid"
)

// Sentinel errors returned by Manager. All of them are safe to render in logs
// and audit details: they never contain an authorization code, token, state,
// nonce, PKCE verifier or client secret.
var (
	ErrConfig           = errors.New("oidc: invalid configuration")
	ErrProviderNotFound = errors.New("oidc: provider not found")
	ErrDiscovery        = errors.New("oidc: provider discovery failed")
	ErrIssuerMismatch   = errors.New("oidc: provider issuer mismatch")
	ErrStateInvalid     = errors.New("oidc: authorization state is invalid")
	ErrStateExpired     = errors.New("oidc: authorization state expired")
	ErrStateReplayed    = errors.New("oidc: authorization state was already used")
	ErrCookieMismatch   = errors.New("oidc: authorization state cookie mismatch")
	ErrCodeExchange     = errors.New("oidc: authorization code exchange failed")
	ErrTokenInvalid     = errors.New("oidc: id token is invalid")
	ErrEmailUnverified  = errors.New("oidc: email is not verified")
	ErrNoUser           = errors.New("oidc: no matching local user")
	ErrUserInactive     = errors.New("oidc: local user is not active")
	ErrIdentityConflict = errors.New("oidc: identity binding conflict")
	ErrBindingRequired  = errors.New("oidc: account binding required")
	ErrIdentityNotFound = errors.New("oidc: identity not found")
)

// ReasonOf maps an error to the audit reason vocabulary. An empty string means
// the error is an unexpected internal failure and should be audited as a
// technical failure by the caller.
func ReasonOf(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrProviderNotFound):
		return ReasonProviderUnknown
	case errors.Is(err, ErrStateInvalid):
		return ReasonStateInvalid
	case errors.Is(err, ErrStateExpired):
		return ReasonStateExpired
	case errors.Is(err, ErrStateReplayed):
		return ReasonStateReplayed
	case errors.Is(err, ErrCookieMismatch):
		return ReasonCookieMismatch
	case errors.Is(err, ErrCodeExchange):
		return ReasonCodeExchangeFailed
	case errors.Is(err, ErrTokenInvalid):
		return ReasonTokenInvalid
	case errors.Is(err, ErrEmailUnverified):
		return ReasonEmailUnverified
	case errors.Is(err, ErrNoUser):
		return ReasonNoUser
	case errors.Is(err, ErrUserInactive):
		return ReasonUserInactive
	case errors.Is(err, ErrIdentityConflict):
		return ReasonIdentityConflict
	case errors.Is(err, ErrIssuerMismatch):
		return ReasonIssuerMismatch
	case errors.Is(err, ErrBindingRequired):
		return ReasonBindingRequired
	case errors.Is(err, ErrIdentityNotFound):
		return ReasonIdentityNotFound
	case errors.Is(err, ErrDiscovery):
		return ReasonDiscoveryFailed
	case errors.Is(err, ErrConfig):
		return ReasonConfigInvalid
	default:
		return ""
	}
}

// Denial augments a login denial with non-reversible email metadata for the
// audit log. The normalized email itself is never exposed; the web layer can
// read the hash and domain with AuditEmail.
type Denial struct {
	Err         error
	EmailHash   string
	EmailDomain string
}

func (d *Denial) Error() string { return d.Err.Error() }
func (d *Denial) Unwrap() error { return d.Err }

func denial(err error, email string) error {
	if err == nil || email == "" {
		return err
	}
	return &Denial{
		Err:         err,
		EmailHash:   HashEmail(email),
		EmailDomain: DomainOfEmail(email),
	}
}

// AuditEmail returns the email hash and domain attached to a denial.
func AuditEmail(err error) (hash, domain string, ok bool) {
	var denial *Denial
	if !errors.As(err, &denial) {
		return "", "", false
	}
	return denial.EmailHash, denial.EmailDomain, true
}

// HashEmail returns a stable SHA-256 hex digest of the normalized email. It is
// suitable for correlating denied logins without storing the address.
func HashEmail(email string) string {
	normalized := strings.ToLower(strings.TrimSpace(email))
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:])
}

// DomainOfEmail returns the lower-case domain part of an email, or an empty
// string when there is no domain.
func DomainOfEmail(email string) string {
	normalized := strings.ToLower(strings.TrimSpace(email))
	at := strings.LastIndexByte(normalized, '@')
	if at < 0 || at == len(normalized)-1 {
		return ""
	}
	return normalized[at+1:]
}
