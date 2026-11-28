// Package oidc implements the OIDC authorization code flow with PKCE, account
// binding and unbinding, and ID Token validation described in
// email/role/status, and never stores access, refresh or ID tokens.
package oidc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"jms2c/internal/config"
	"jms2c/internal/secretfile"
	"jms2c/internal/store"
)

const (
	discoveryCacheTTL = time.Hour
	stateTTLFallback  = 10 * time.Minute
	discoveryFallback = 10 * time.Second
	clockSkew         = 60 * time.Second
)

// Options injects dependencies for the manager. All fields are optional.
type Options struct {
	// HTTPClient is used for discovery, token and JWKS requests. The manager
	// takes a copy, applies DiscoveryTimeout and disables redirects so a
	// provider cannot bounce a request to another host.
	HTTPClient *http.Client
	// Now is the clock used for state expiry, audit timestamps and token
	// validation. It defaults to time.Now.
	Now func() time.Time
	// Logger receives provider-level operational messages only. It never gets
	// codes, tokens, states, nonces, PKCE verifiers or secrets.
	Logger *slog.Logger
	// DiscoveryCache overrides the built-in one-hour in-memory cache.
	DiscoveryCache DiscoveryCache
	// MFARequired lets the caller apply local TOTP state to a successful OIDC
	// login. Returning true makes the caller show /login/2fa instead of
	// creating a full session.
	MFARequired func(ctx context.Context, user *store.User) (bool, error)
}

// Info is the display-safe provider description used by the login page.
type Info struct {
	ID   string
	Name string
}

// Discovery is one cached provider discovery result. Verifier is derived from
// Provider and shares its JWKS cache.
type Discovery struct {
	Provider              *gooidc.Provider
	Verifier              *gooidc.IDTokenVerifier
	Issuer                string
	AuthorizationEndpoint string
	TokenEndpoint         string
	JWKSEndpoint          string
	FetchedAt             time.Time
}

// DiscoveryCache stores discovery results. Implementations must be safe for
// concurrent use. The manager revalidates FetchedAt and Issuer on every read.
type DiscoveryCache interface {
	Get(providerID string) (Discovery, bool)
	Put(providerID string, discovery Discovery)
}

type providerConfig struct {
	info               Info
	issuer             string
	clientID           string
	clientSecret       string
	scopes             []string
	emailClaim         string
	emailVerifiedClaim string
	authStyle          oauth2.AuthStyle
	autoBindByEmail    bool
	allowInsecureHTTP  bool

	discoveryMu sync.Mutex
}

// Manager owns the configured providers and the identity/state repositories.
// It is safe for concurrent use.
type Manager struct {
	cfg        *config.Config
	st         *store.Store
	opts       Options
	httpClient *http.Client
	now        func() time.Time
	logger     *slog.Logger
	cache      DiscoveryCache

	providers map[string]*providerConfig
	order     []string
}

// New builds a manager from already-validated configuration. It resolves
// client secrets but deliberately does not contact providers, so a temporarily
// unavailable identity provider never prevents the process (and password
// login) from starting. Discovery failures are reported by StartLogin.
func New(cfg *config.Config, st *store.Store, opts Options) (*Manager, error) {
	if cfg == nil {
		return nil, fmt.Errorf("%w: config is required", ErrConfig)
	}
	if st == nil {
		return nil, fmt.Errorf("%w: store is required", ErrConfig)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if opts.DiscoveryCache == nil {
		opts.DiscoveryCache = newMemoryDiscoveryCache()
	}
	timeout := cfg.Security.OIDC.DiscoveryTimeout.Duration()
	if timeout <= 0 {
		timeout = discoveryFallback
	}

	m := &Manager{
		cfg:        cfg,
		st:         st,
		opts:       opts,
		httpClient: makeHTTPClient(opts.HTTPClient, timeout),
		now:        opts.Now,
		logger:     opts.Logger,
		cache:      opts.DiscoveryCache,
		providers:  make(map[string]*providerConfig),
	}
	if !cfg.Security.OIDC.Enabled {
		return m, nil
	}
	if len(cfg.Security.OIDC.Providers) == 0 {
		return nil, fmt.Errorf("%w: security.oidc.enabled requires at least one provider", ErrConfig)
	}
	if len(cfg.Security.OIDC.Providers) > 4 {
		return nil, fmt.Errorf("%w: at most four oidc providers are supported", ErrConfig)
	}
	for _, provider := range cfg.Security.OIDC.Providers {
		built, err := m.buildProvider(provider)
		if err != nil {
			return nil, err
		}
		if _, exists := m.providers[built.info.ID]; exists {
			return nil, fmt.Errorf("%w: duplicate provider id %q", ErrConfig, built.info.ID)
		}
		m.providers[built.info.ID] = built
		m.order = append(m.order, built.info.ID)
	}
	return m, nil
}

// Enabled reports whether OIDC login is configured.
func (m *Manager) Enabled() bool { return m != nil && len(m.order) > 0 }

// Providers returns the configured providers in configuration order. The
// result is empty when OIDC is disabled.
func (m *Manager) Providers() []Info {
	if m == nil {
		return []Info{}
	}
	out := make([]Info, 0, len(m.order))
	for _, id := range m.order {
		out = append(out, m.providers[id].info)
	}
	return out
}

// Provider returns one provider's display info.
func (m *Manager) Provider(providerID string) (Info, bool) {
	if m == nil {
		return Info{}, false
	}
	p, ok := m.providers[providerID]
	if !ok {
		return Info{}, false
	}
	return p.info, true
}

// StateCookieName is the recommended cookie name for the state double-submit
// check. __Host- requires Secure, so development mode uses a plain name.
func (m *Manager) StateCookieName() string {
	if m != nil && m.cfg.Server.DevInsecureCookies {
		return "jms_oidc_state"
	}
	return "__Host-jms_oidc_state"
}

// StateTTL is the authorization request lifetime.
func (m *Manager) StateTTL() time.Duration {
	if m == nil || m.cfg.Security.OIDC.StateTTLMinutes <= 0 {
		return stateTTLFallback
	}
	return time.Duration(m.cfg.Security.OIDC.StateTTLMinutes) * time.Minute
}

// CleanupStates removes expired and long-consumed authorization states. It is
// safe to call from a maintenance loop.
func (m *Manager) CleanupStates(ctx context.Context) (int64, error) {
	if m == nil || m.st == nil {
		return 0, fmt.Errorf("%w: manager is not initialized", ErrConfig)
	}
	return m.st.Identity().CleanupStates(ctx, m.now().Unix())
}

func (m *Manager) buildProvider(raw config.OIDCProviderConfig) (*providerConfig, error) {
	id := strings.TrimSpace(raw.ID)
	if id == "" {
		return nil, fmt.Errorf("%w: provider id is required", ErrConfig)
	}
	name := strings.TrimSpace(raw.Name)
	if name == "" {
		return nil, fmt.Errorf("%w: provider %q: name is required", ErrConfig, id)
	}
	issuer := raw.Issuer
	if strings.TrimSpace(issuer) == "" {
		return nil, fmt.Errorf("%w: provider %q: issuer is required", ErrConfig, id)
	}
	if raw.AllowInsecureHTTP && !m.cfg.Server.DevInsecureCookies {
		return nil, fmt.Errorf("%w: provider %q: allow_insecure_http requires dev_insecure_cookies", ErrConfig, id)
	}
	if err := validateEndpoint(issuer, raw.AllowInsecureHTTP); err != nil {
		return nil, fmt.Errorf("%w: provider %q: issuer %v", ErrConfig, id, err)
	}
	clientID := strings.TrimSpace(raw.ClientID)
	if clientID == "" {
		return nil, fmt.Errorf("%w: provider %q: client_id is required", ErrConfig, id)
	}

	scopes := append([]string(nil), raw.Scopes...)
	if len(scopes) == 0 {
		scopes = []string{"openid", "email", "profile"}
	}
	if !contains(scopes, "openid") || !contains(scopes, "email") {
		return nil, fmt.Errorf("%w: provider %q: scopes must include openid and email", ErrConfig, id)
	}
	emailClaim := strings.TrimSpace(raw.EmailClaim)
	if emailClaim == "" {
		emailClaim = "email"
	}
	emailVerifiedClaim := strings.TrimSpace(raw.EmailVerifiedClaim)
	if emailVerifiedClaim == "" {
		emailVerifiedClaim = "email_verified"
	}
	authStyle, err := authStyleFor(strings.TrimSpace(raw.TokenAuthMethod))
	if err != nil {
		return nil, fmt.Errorf("%w: provider %q: %v", ErrConfig, id, err)
	}
	secret, err := m.loadClientSecret(id, raw)
	if err != nil {
		return nil, err
	}

	return &providerConfig{
		info:               Info{ID: id, Name: name},
		issuer:             issuer,
		clientID:           clientID,
		clientSecret:       secret,
		scopes:             scopes,
		emailClaim:         emailClaim,
		emailVerifiedClaim: emailVerifiedClaim,
		authStyle:          authStyle,
		autoBindByEmail:    raw.AutoBindByEmailEnabled(),
		allowInsecureHTTP:  raw.AllowInsecureHTTP,
	}, nil
}

func (m *Manager) loadClientSecret(providerID string, raw config.OIDCProviderConfig) (string, error) {
	envName := strings.TrimSpace(raw.ClientSecretEnv)
	fileName := strings.TrimSpace(raw.ClientSecretFile)
	switch {
	case envName != "" && fileName != "":
		return "", fmt.Errorf("%w: provider %q: client_secret_env and client_secret_file are mutually exclusive", ErrConfig, providerID)
	case envName != "":
		value := strings.TrimSpace(os.Getenv(envName))
		if value == "" {
			return "", fmt.Errorf("%w: provider %q: environment variable %q is empty", ErrConfig, providerID, envName)
		}
		return value, nil
	case fileName != "":
		path := m.cfg.ResolvePath(fileName)
		value, err := secretfile.ReadTrimmed(path)
		if err != nil {
			return "", fmt.Errorf("%w: provider %q: client secret file: %v", ErrConfig, providerID, err)
		}
		if value == "" {
			return "", fmt.Errorf("%w: provider %q: client secret file is empty", ErrConfig, providerID)
		}
		return value, nil
	default:
		return "", fmt.Errorf("%w: provider %q: client_secret_env or client_secret_file is required", ErrConfig, providerID)
	}
}

// discover returns a live or cached discovery result. The provider mutex
// serializes refreshes; the cache is rechecked after taking it.
func (m *Manager) discover(ctx context.Context, p *providerConfig) (Discovery, error) {
	if cached, ok := m.cache.Get(p.info.ID); ok {
		if discoveryFresh(cached, m.now()) {
			if cached.Issuer != p.issuer {
				m.logger.Error("oidc discovery issuer mismatch", "provider", p.info.ID)
				return Discovery{}, fmt.Errorf("%w: provider %q", ErrIssuerMismatch, p.info.ID)
			}
			if cached.Provider != nil {
				// Rebuild the verifier so a cache shared between managers
				// always uses this manager's client ID and clock.
				cached.Verifier = m.verifierFor(p, cached.Provider)
				return cached, nil
			}
		}
	}

	p.discoveryMu.Lock()
	defer p.discoveryMu.Unlock()

	if cached, ok := m.cache.Get(p.info.ID); ok && discoveryFresh(cached, m.now()) {
		if cached.Issuer != p.issuer {
			m.logger.Error("oidc discovery issuer mismatch", "provider", p.info.ID)
			return Discovery{}, fmt.Errorf("%w: provider %q", ErrIssuerMismatch, p.info.ID)
		}
		if cached.Provider != nil {
			cached.Verifier = m.verifierFor(p, cached.Provider)
			return cached, nil
		}
	}

	discoveryCtx, cancel := context.WithTimeout(ctx, m.discoveryTimeout())
	defer cancel()
	discoveryCtx = gooidc.ClientContext(discoveryCtx, m.httpClient)

	provider, err := gooidc.NewProvider(discoveryCtx, p.issuer)
	if err != nil {
		var mismatch *gooidc.IssuerMismatchError
		if errors.As(err, &mismatch) {
			m.logger.Error("oidc discovery issuer mismatch", "provider", p.info.ID)
			return Discovery{}, fmt.Errorf("%w: provider %q", ErrIssuerMismatch, p.info.ID)
		}
		m.logger.Warn("oidc discovery failed", "provider", p.info.ID, "error_class", "discovery")
		return Discovery{}, fmt.Errorf("%w: provider %q", ErrDiscovery, p.info.ID)
	}

	var metadata struct {
		Issuer        string `json:"issuer"`
		Authorization string `json:"authorization_endpoint"`
		Token         string `json:"token_endpoint"`
		JWKS          string `json:"jwks_uri"`
	}
	if err := provider.Claims(&metadata); err != nil {
		m.logger.Warn("oidc discovery claims failed", "provider", p.info.ID, "error_class", "discovery")
		return Discovery{}, fmt.Errorf("%w: provider %q", ErrDiscovery, p.info.ID)
	}
	if metadata.Issuer != p.issuer {
		m.logger.Error("oidc discovery issuer mismatch", "provider", p.info.ID)
		return Discovery{}, fmt.Errorf("%w: provider %q", ErrIssuerMismatch, p.info.ID)
	}
	if err := validateEndpoint(metadata.Authorization, p.allowInsecureHTTP); err != nil {
		m.logger.Warn("oidc discovery authorization endpoint rejected", "provider", p.info.ID)
		return Discovery{}, fmt.Errorf("%w: provider %q: %v", ErrDiscovery, p.info.ID, err)
	}
	if err := validateEndpoint(metadata.Token, p.allowInsecureHTTP); err != nil {
		m.logger.Warn("oidc discovery token endpoint rejected", "provider", p.info.ID)
		return Discovery{}, fmt.Errorf("%w: provider %q: %v", ErrDiscovery, p.info.ID, err)
	}
	if err := validateEndpoint(metadata.JWKS, p.allowInsecureHTTP); err != nil {
		m.logger.Warn("oidc discovery JWKS endpoint rejected", "provider", p.info.ID)
		return Discovery{}, fmt.Errorf("%w: provider %q: %v", ErrDiscovery, p.info.ID, err)
	}

	result := Discovery{
		Provider:              provider,
		Verifier:              m.verifierFor(p, provider),
		Issuer:                metadata.Issuer,
		AuthorizationEndpoint: metadata.Authorization,
		TokenEndpoint:         metadata.Token,
		JWKSEndpoint:          metadata.JWKS,
		FetchedAt:             m.now(),
	}
	m.cache.Put(p.info.ID, result)
	return result, nil
}

func (m *Manager) verifierFor(p *providerConfig, provider *gooidc.Provider) *gooidc.IDTokenVerifier {
	return provider.Verifier(&gooidc.Config{
		ClientID:             p.clientID,
		SupportedSigningAlgs: []string{gooidc.RS256, gooidc.ES256},
		Now: func() time.Time {
			// Allow the 60-second clock skew required by the spec. go-oidc
			// rejects a token whose exp is before this clock.
			return m.now().Add(-clockSkew)
		},
	})
}

func (m *Manager) oauth2Config(p *providerConfig, discovery Discovery) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     p.clientID,
		ClientSecret: p.clientSecret,
		Endpoint: oauth2.Endpoint{
			AuthURL:   discovery.AuthorizationEndpoint,
			TokenURL:  discovery.TokenEndpoint,
			AuthStyle: p.authStyle,
		},
		RedirectURL: m.redirectURI(p.info.ID),
		Scopes:      p.scopes,
	}
}

func (m *Manager) redirectURI(providerID string) string {
	base := strings.TrimRight(m.cfg.PublicURL("/"), "/")
	return base + "/auth/oidc/" + url.PathEscape(providerID) + "/callback"
}

func (m *Manager) discoveryTimeout() time.Duration {
	timeout := m.cfg.Security.OIDC.DiscoveryTimeout.Duration()
	if timeout <= 0 {
		return discoveryFallback
	}
	return timeout
}

func makeHTTPClient(base *http.Client, timeout time.Duration) *http.Client {
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if base == nil {
		return &http.Client{Timeout: timeout, CheckRedirect: noRedirect}
	}
	clone := *base
	clone.Timeout = timeout
	clone.CheckRedirect = noRedirect
	return &clone
}

func authStyleFor(method string) (oauth2.AuthStyle, error) {
	switch method {
	case "", "client_secret_basic":
		return oauth2.AuthStyleInHeader, nil
	case "client_secret_post":
		return oauth2.AuthStyleInParams, nil
	default:
		return 0, fmt.Errorf("token_auth_method must be client_secret_basic or client_secret_post")
	}
}

func validateEndpoint(raw string, allowHTTP bool) error {
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("endpoint is not a valid URL")
	}
	if !parsed.IsAbs() || parsed.Host == "" || parsed.User != nil {
		return fmt.Errorf("endpoint must be an absolute URL")
	}
	if parsed.Fragment != "" {
		return fmt.Errorf("endpoint must not contain a fragment")
	}
	switch parsed.Scheme {
	case "https":
		return nil
	case "http":
		if allowHTTP {
			return nil
		}
		return fmt.Errorf("endpoint must use https")
	default:
		return fmt.Errorf("endpoint must use https")
	}
}

func discoveryFresh(discovery Discovery, now time.Time) bool {
	if discovery.Provider == nil || discovery.FetchedAt.IsZero() {
		return false
	}
	age := now.Sub(discovery.FetchedAt)
	return age < discoveryCacheTTL && age > -discoveryCacheTTL
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

type memoryDiscoveryCache struct {
	mu      sync.RWMutex
	entries map[string]Discovery
}

func newMemoryDiscoveryCache() *memoryDiscoveryCache {
	return &memoryDiscoveryCache{entries: make(map[string]Discovery)}
}

func (c *memoryDiscoveryCache) Get(providerID string) (Discovery, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	discovery, ok := c.entries[providerID]
	return discovery, ok
}

func (c *memoryDiscoveryCache) Put(providerID string, discovery Discovery) {
	c.mu.Lock()
	c.entries[providerID] = discovery
	c.mu.Unlock()
}
