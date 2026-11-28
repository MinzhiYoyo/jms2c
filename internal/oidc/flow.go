package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"jms2c/internal/store"
)

const (
	defaultLoginReturn = "/account"
	defaultBindReturn  = "/account/settings"
	authSecretBytes    = 32

	// maxTokenResponseBytes caps the token endpoint response accepted by the
	// code exchange. A provider cannot force the process to buffer an
	// unbounded JSON document.
	maxTokenResponseBytes = 1 << 20
	// maxReturnToLen matches the web-side limit in internal/web.
	maxReturnToLen = 2048
)

var errTokenResponseTooLarge = errors.New("oidc: token response body exceeds limit")

// Result is the outcome of a successful OIDC login or binding.
type Result struct {
	User     *store.User
	Identity *store.UserIdentity
	// BoundNow is true when this login created the binding by verified email,
	// or when an explicit bind succeeded.
	BoundNow bool
	// MFARequired is populated only when Options.MFARequired is set. Otherwise
	// the caller must apply its own local 2FA policy.
	MFARequired bool
	ReturnTo    string
}

// StartLogin creates a one-time state and returns the authorization URL and
// raw state value. The caller must set the state Cookie (see StateCookieName)
// to stateRaw before redirecting the browser. next is restricted to a local
// absolute path; anything else falls back to /account.
func (m *Manager) StartLogin(ctx context.Context, providerID, returnTo string) (string, string, error) {
	p, err := m.provider(providerID)
	if err != nil {
		return "", "", err
	}
	discovery, err := m.discover(ctx, p)
	if err != nil {
		return "", "", err
	}
	stateRaw, nonce, verifier, err := newAuthSecrets()
	if err != nil {
		return "", "", err
	}
	now := m.now()
	state := &store.OIDCState{
		StateHash:    hashState(stateRaw),
		ProviderID:   p.info.ID,
		Nonce:        nonce,
		PKCEVerifier: verifier,
		Mode:         store.OIDCStateModeLogin,
		ReturnTo:     sanitizeReturnTo(returnTo, defaultLoginReturn),
		CreatedAt:    now.Unix(),
		ExpiresAt:    now.Add(m.StateTTL()).Unix(),
	}
	if err := m.st.Identity().CreateState(ctx, state); err != nil {
		return "", "", err
	}
	authURL := m.oauth2Config(p, discovery).AuthCodeURL(
		stateRaw,
		gooidc.Nonce(nonce),
		oauth2.S256ChallengeOption(verifier),
	)
	return authURL, stateRaw, nil
}

// StartBind creates a one-time binding state for the signed-in user. The
// caller is responsible for password confirmation and CSRF before calling
// this method.
func (m *Manager) StartBind(ctx context.Context, userID int64, providerID, returnTo string) (string, string, error) {
	p, err := m.provider(providerID)
	if err != nil {
		return "", "", err
	}
	if userID <= 0 {
		return "", "", ErrUserInactive
	}
	user, err := m.st.Users().GetByID(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", "", ErrUserInactive
		}
		return "", "", err
	}
	if !user.IsActive() {
		return "", "", ErrUserInactive
	}
	existing, err := m.st.Identity().GetByUserProvider(ctx, userID, providerID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", "", err
	}
	if existing != nil {
		return "", "", ErrIdentityConflict
	}
	discovery, err := m.discover(ctx, p)
	if err != nil {
		return "", "", err
	}
	stateRaw, nonce, verifier, err := newAuthSecrets()
	if err != nil {
		return "", "", err
	}
	now := m.now()
	state := &store.OIDCState{
		StateHash:    hashState(stateRaw),
		ProviderID:   p.info.ID,
		Nonce:        nonce,
		PKCEVerifier: verifier,
		Mode:         store.OIDCStateModeBind,
		UserID:       &userID,
		ReturnTo:     sanitizeReturnTo(returnTo, defaultBindReturn),
		CreatedAt:    now.Unix(),
		ExpiresAt:    now.Add(m.StateTTL()).Unix(),
	}
	if err := m.st.Identity().CreateState(ctx, state); err != nil {
		return "", "", err
	}
	authURL := m.oauth2Config(p, discovery).AuthCodeURL(
		stateRaw,
		gooidc.Nonce(nonce),
		oauth2.S256ChallengeOption(verifier),
	)
	return authURL, stateRaw, nil
}

// FinishLogin completes a login callback. The caller must pass the raw state
// from the query and the raw state from the Cookie; they are compared in
// constant time before the state is consumed. A successful result means the
// first factor succeeded; the caller still creates a session or an MFA
// challenge based on Result.MFARequired.
func (m *Manager) FinishLogin(ctx context.Context, providerID, code, stateRaw, cookieState string) (Result, error) {
	p, err := m.provider(providerID)
	if err != nil {
		return Result{}, err
	}
	state, err := m.consumeState(ctx, p, store.OIDCStateModeLogin, nil, stateRaw, cookieState)
	if err != nil {
		return Result{}, err
	}
	discovery, err := m.discover(ctx, p)
	if err != nil {
		return Result{}, err
	}
	claims, err := m.exchangeAndVerify(ctx, p, discovery, state, code)
	if err != nil {
		return Result{}, err
	}

	now := m.now().Unix()
	var result Result
	err = m.st.InTx(ctx, func(tx *store.Tx) error {
		repo := tx.Identity()
		identity, err := repo.GetByProviderSubject(ctx, p.info.ID, claims.Subject)
		switch {
		case err == nil:
			if identity.Issuer != p.issuer {
				return fmt.Errorf("%w: provider %q", ErrIssuerMismatch, p.info.ID)
			}
			user, err := tx.Users().GetByID(ctx, identity.UserID)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return denial(ErrUserInactive, claims.Email)
				}
				return err
			}
			if !user.IsActive() {
				return denial(ErrUserInactive, claims.Email)
			}
			emailChanged := identity.EmailAtProvider != claims.Email
			if err := repo.TouchIdentityLogin(ctx, identity.ID, claims.Email, now); err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return denial(ErrUserInactive, claims.Email)
				}
				return err
			}
			identity.EmailAtProvider = claims.Email
			identity.LastLoginAt = &now
			if emailChanged {
				identity.LastEmailAt = &now
			}
			result = Result{User: user, Identity: identity}
			return nil

		case errors.Is(err, store.ErrNotFound):
			if !p.autoBindByEmail {
				return denial(ErrBindingRequired, claims.Email)
			}
			user, err := tx.Users().GetByEmail(ctx, claims.Email)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return denial(ErrNoUser, claims.Email)
				}
				return err
			}
			if !user.IsActive() {
				return denial(ErrUserInactive, claims.Email)
			}
			existing, err := repo.GetByUserProvider(ctx, user.ID, p.info.ID)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			if existing != nil {
				return denial(ErrIdentityConflict, claims.Email)
			}
			identity := &store.UserIdentity{
				UserID:          user.ID,
				ProviderID:      p.info.ID,
				Issuer:          p.issuer,
				Subject:         claims.Subject,
				EmailAtProvider: claims.Email,
				CreatedAt:       now,
				LastLoginAt:     &now,
			}
			if err := repo.CreateIdentity(ctx, identity); err != nil {
				if store.IsUniqueViolation(err) {
					return denial(ErrIdentityConflict, claims.Email)
				}
				return err
			}
			result = Result{User: user, Identity: identity, BoundNow: true}
			return nil

		default:
			return err
		}
	})
	if err != nil {
		return Result{}, err
	}
	result.ReturnTo = state.ReturnTo
	if m.opts.MFARequired != nil {
		required, err := m.opts.MFARequired(ctx, result.User)
		if err != nil {
			return Result{}, err
		}
		result.MFARequired = required
	}
	return result, nil
}

// FinishBind completes an explicit binding callback. state.UserID must equal
// the signed-in user; the provider must not already be bound to that user and
// the subject must not belong to anyone else.
func (m *Manager) FinishBind(ctx context.Context, userID int64, providerID, code, stateRaw, cookieState string) (Result, error) {
	p, err := m.provider(providerID)
	if err != nil {
		return Result{}, err
	}
	state, err := m.consumeState(ctx, p, store.OIDCStateModeBind, &userID, stateRaw, cookieState)
	if err != nil {
		return Result{}, err
	}
	discovery, err := m.discover(ctx, p)
	if err != nil {
		return Result{}, err
	}
	claims, err := m.exchangeAndVerify(ctx, p, discovery, state, code)
	if err != nil {
		return Result{}, err
	}

	now := m.now().Unix()
	var result Result
	err = m.st.InTx(ctx, func(tx *store.Tx) error {
		user, err := tx.Users().GetByID(ctx, userID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return denial(ErrUserInactive, claims.Email)
			}
			return err
		}
		if !user.IsActive() {
			return denial(ErrUserInactive, claims.Email)
		}
		repo := tx.Identity()
		existing, err := repo.GetByUserProvider(ctx, userID, p.info.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if existing != nil {
			return denial(ErrIdentityConflict, claims.Email)
		}
		existing, err = repo.GetByProviderSubject(ctx, p.info.ID, claims.Subject)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if existing != nil {
			return denial(ErrIdentityConflict, claims.Email)
		}
		identity := &store.UserIdentity{
			UserID:          userID,
			ProviderID:      p.info.ID,
			Issuer:          p.issuer,
			Subject:         claims.Subject,
			EmailAtProvider: claims.Email,
			CreatedAt:       now,
		}
		if err := repo.CreateIdentity(ctx, identity); err != nil {
			if store.IsUniqueViolation(err) {
				return denial(ErrIdentityConflict, claims.Email)
			}
			return err
		}
		result = Result{User: user, Identity: identity, BoundNow: true}
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	result.ReturnTo = state.ReturnTo
	return result, nil
}

// Unbind removes one of the user's own identities and returns the deleted row
// for audit and security-mail use. Attempts to remove someone else's identity
// are reported as ErrIdentityNotFound.
func (m *Manager) Unbind(ctx context.Context, userID, identityID int64) (*store.UserIdentity, error) {
	if m == nil || m.st == nil || userID <= 0 || identityID <= 0 {
		return nil, ErrIdentityNotFound
	}
	repo := m.st.Identity()
	identity, err := repo.GetByID(ctx, identityID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrIdentityNotFound
		}
		return nil, err
	}
	if identity.UserID != userID {
		return nil, ErrIdentityNotFound
	}
	if err := repo.DeleteIdentity(ctx, identityID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrIdentityNotFound
		}
		return nil, err
	}
	return identity, nil
}

// ListIdentities returns the user's bindings for the account settings page.
func (m *Manager) ListIdentities(ctx context.Context, userID int64) ([]store.UserIdentity, error) {
	if m == nil || m.st == nil || userID <= 0 {
		return nil, ErrIdentityNotFound
	}
	return m.st.Identity().ListByUser(ctx, userID)
}

func (m *Manager) provider(providerID string) (*providerConfig, error) {
	if m == nil {
		return nil, ErrProviderNotFound
	}
	p, ok := m.providers[providerID]
	if !ok {
		return nil, ErrProviderNotFound
	}
	return p, nil
}

func (m *Manager) consumeState(ctx context.Context, p *providerConfig, mode string, userID *int64, stateRaw, cookieState string) (*store.OIDCState, error) {
	if stateRaw == "" {
		return nil, ErrStateInvalid
	}
	if cookieState == "" {
		return nil, ErrCookieMismatch
	}
	if subtle.ConstantTimeCompare([]byte(stateRaw), []byte(cookieState)) != 1 {
		return nil, ErrCookieMismatch
	}

	now := m.now().Unix()
	hash := hashState(stateRaw)
	state, err := m.st.Identity().ConsumeState(ctx, hash[:], now)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		stored, getErr := m.st.Identity().GetState(ctx, hash[:])
		if getErr != nil {
			if errors.Is(getErr, store.ErrNotFound) {
				return nil, ErrStateInvalid
			}
			return nil, getErr
		}
		if stored.ConsumedAt != nil {
			return nil, ErrStateReplayed
		}
		if stored.ExpiresAt <= now {
			return nil, ErrStateExpired
		}
		return nil, ErrStateInvalid
	}
	if state.ProviderID != p.info.ID {
		return nil, ErrStateInvalid
	}
	if state.Mode != mode {
		return nil, ErrStateInvalid
	}
	switch mode {
	case store.OIDCStateModeLogin:
		if state.UserID != nil {
			return nil, ErrStateInvalid
		}
	case store.OIDCStateModeBind:
		if state.UserID == nil || userID == nil || *state.UserID != *userID {
			return nil, ErrStateInvalid
		}
	}
	if state.ExpiresAt <= now {
		return nil, ErrStateExpired
	}
	return state, nil
}

type verifiedClaims struct {
	Issuer        string
	Subject       string
	Email         string
	EmailVerified bool
}

func (m *Manager) exchangeAndVerify(ctx context.Context, p *providerConfig, discovery Discovery, state *store.OIDCState, code string) (*verifiedClaims, error) {
	if strings.TrimSpace(code) == "" {
		return nil, fmt.Errorf("%w: authorization code is missing", ErrCodeExchange)
	}
	exchangeCtx, cancel := context.WithTimeout(ctx, m.discoveryTimeout())
	defer cancel()
	exchangeCtx = context.WithValue(exchangeCtx, oauth2.HTTPClient, m.tokenHTTPClient())

	token, err := m.oauth2Config(p, discovery).Exchange(exchangeCtx, code, oauth2.VerifierOption(state.PKCEVerifier))
	if err != nil {
		m.logger.Warn("oidc code exchange failed", "provider", p.info.ID, "error_class", "code_exchange")
		return nil, fmt.Errorf("%w: token endpoint rejected the authorization code", ErrCodeExchange)
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || strings.TrimSpace(rawIDToken) == "" {
		return nil, fmt.Errorf("%w: token response has no id_token", ErrTokenInvalid)
	}
	if discovery.Verifier == nil {
		return nil, fmt.Errorf("%w: provider %q has no verifier", ErrDiscovery, p.info.ID)
	}

	verifyCtx, verifyCancel := context.WithTimeout(ctx, m.discoveryTimeout())
	defer verifyCancel()
	idToken, err := discovery.Verifier.Verify(verifyCtx, rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("%w: signature or registered claims", ErrTokenInvalid)
	}
	if idToken.Issuer != p.issuer {
		return nil, fmt.Errorf("%w: issuer", ErrTokenInvalid)
	}
	if strings.TrimSpace(idToken.Subject) == "" {
		return nil, fmt.Errorf("%w: subject", ErrTokenInvalid)
	}
	if idToken.IssuedAt.IsZero() || idToken.IssuedAt.After(m.now().Add(clockSkew)) {
		return nil, fmt.Errorf("%w: issued-at", ErrTokenInvalid)
	}

	var rawClaims map[string]any
	if err := idToken.Claims(&rawClaims); err != nil {
		return nil, fmt.Errorf("%w: claims", ErrTokenInvalid)
	}
	if len(idToken.Audience) > 1 {
		azp, _ := rawClaims["azp"].(string)
		if azp != p.clientID {
			return nil, fmt.Errorf("%w: azp", ErrTokenInvalid)
		}
	}
	if idToken.Nonce == "" || state.Nonce == "" ||
		subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(state.Nonce)) != 1 {
		return nil, fmt.Errorf("%w: nonce", ErrTokenInvalid)
	}

	emailValue, ok := rawClaims[p.emailClaim]
	if !ok {
		return nil, fmt.Errorf("%w: email claim is missing", ErrTokenInvalid)
	}
	email, ok := emailValue.(string)
	if !ok {
		return nil, fmt.Errorf("%w: email claim is not a string", ErrTokenInvalid)
	}
	email = normalizeEmail(email)
	if email == "" {
		return nil, fmt.Errorf("%w: email claim is empty", ErrTokenInvalid)
	}
	if !claimTrue(rawClaims[p.emailVerifiedClaim]) {
		return nil, denial(ErrEmailUnverified, email)
	}
	return &verifiedClaims{
		Issuer:        idToken.Issuer,
		Subject:       idToken.Subject,
		Email:         email,
		EmailVerified: true,
	}, nil
}

func newAuthSecrets() (stateRaw, nonce, verifier string, err error) {
	stateRaw, err = randomValue(authSecretBytes)
	if err != nil {
		return "", "", "", err
	}
	nonce, err = randomValue(authSecretBytes)
	if err != nil {
		return "", "", "", err
	}
	verifier, err = randomValue(authSecretBytes)
	if err != nil {
		return "", "", "", err
	}
	return stateRaw, nonce, verifier, nil
}

func randomValue(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func hashState(stateRaw string) []byte {
	sum := sha256.Sum256([]byte(stateRaw))
	return sum[:]
}

// tokenHTTPClient returns a per-exchange client whose transport caps the token
// response body. Discovery and JWKS keep using the manager's shared client.
func (m *Manager) tokenHTTPClient() *http.Client {
	base := http.RoundTripper(http.DefaultTransport)
	var client http.Client
	if m != nil && m.httpClient != nil {
		client = *m.httpClient
		if client.Transport != nil {
			base = client.Transport
		}
	}
	client.Transport = tokenBodyLimitTransport{base: base, limit: maxTokenResponseBytes}
	return &client
}

// tokenBodyLimitTransport bounds the response body of a token endpoint call so
// a hostile provider cannot stream an unbounded document into memory. The
// error never contains token material.
type tokenBodyLimitTransport struct {
	base  http.RoundTripper
	limit int64
}

func (t tokenBodyLimitTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.Body == nil {
		return resp, nil
	}
	if resp.ContentLength > t.limit {
		_ = resp.Body.Close()
		return nil, errTokenResponseTooLarge
	}
	resp.Body = &limitedBody{ReadCloser: resp.Body, remaining: t.limit}
	return resp, nil
}

type limitedBody struct {
	io.ReadCloser
	remaining int64
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		var probe [1]byte
		n, err := b.ReadCloser.Read(probe[:])
		if n > 0 {
			return 0, errTokenResponseTooLarge
		}
		return 0, err
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.ReadCloser.Read(p)
	b.remaining -= int64(n)
	return n, err
}

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func claimTrue(value any) bool {
	switch typed := value.(type) {
	case bool:
		return typed
	case string:
		return strings.EqualFold(strings.TrimSpace(typed), "true")
	default:
		return false
	}
}

// sanitizeReturnTo allows only a single leading slash and rejects absolute
// URLs, scheme-relative paths, backslashes, fragments and control characters.
func sanitizeReturnTo(raw, fallback string) string {
	value := strings.TrimSpace(raw)
	if value == "" {
		return fallback
	}
	if len(value) > maxReturnToLen {
		return fallback
	}
	if strings.IndexFunc(value, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return fallback
	}
	if !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") {
		return fallback
	}
	if strings.Contains(value, "\\") {
		return fallback
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.IsAbs() || parsed.Scheme != "" || parsed.Host != "" ||
		parsed.User != nil || parsed.Fragment != "" {
		return fallback
	}
	if !strings.HasPrefix(parsed.Path, "/") || strings.HasPrefix(parsed.Path, "//") ||
		strings.Contains(parsed.Path, "\\") {
		return fallback
	}
	return value
}
