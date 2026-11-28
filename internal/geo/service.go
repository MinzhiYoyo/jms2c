package geo

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"jms2c/internal/naming"
)

const (
	// DefaultDNSTimeout is the DNS deadline used when Options leaves it zero.
	DefaultDNSTimeout = 3 * time.Second
	// DefaultMaxAddresses is the lookup cap used when Options leaves it zero.
	DefaultMaxAddresses = 8
	// DefaultCacheTTL is the in-memory cache lifetime; the spec keeps entries
	// for one hour.
	DefaultCacheTTL = time.Hour
)

var defaultPrivateSuffixes = [...]string{".local", ".lan", ".internal", ".home.arpa"}

// Options controls DNS, address selection, caching and the optional online
// fallback. The zero value uses the defaults documented on each field.
type Options struct {
	// DNSTimeout bounds one domain lookup. Zero uses DefaultDNSTimeout.
	DNSTimeout time.Duration
	// MaxAddresses caps how many public addresses are looked up. Zero uses
	// DefaultMaxAddresses; values above 8 are reduced to 8.
	MaxAddresses int
	// CacheTTL is the lifetime of the IP and host caches. Zero uses
	// DefaultCacheTTL; a negative value disables caching.
	CacheTTL time.Duration
	// PrivateSuffixes lists host suffixes treated as private. A nil slice uses
	// .local, .lan, .internal and .home.arpa. "localhost" is always private.
	PrivateSuffixes []string
	// AllowOnlineFallback enables OnlineLocator calls for public addresses the
	// offline database does not know. It is false by default.
	AllowOnlineFallback bool
}

func (o Options) withDefaults() Options {
	if o.DNSTimeout <= 0 {
		o.DNSTimeout = DefaultDNSTimeout
	}
	if o.MaxAddresses <= 0 {
		o.MaxAddresses = DefaultMaxAddresses
	}
	if o.MaxAddresses > DefaultMaxAddresses {
		o.MaxAddresses = DefaultMaxAddresses
	}
	if o.CacheTTL == 0 {
		o.CacheTTL = DefaultCacheTTL
	}
	if o.PrivateSuffixes == nil {
		o.PrivateSuffixes = append([]string(nil), defaultPrivateSuffixes[:]...)
	}
	o.PrivateSuffixes = normalizeSuffixes(o.PrivateSuffixes)
	return o
}

// NetResolver adapts the process resolver to Resolver and returns both A and
// AAAA records.
type NetResolver struct{}

var _ Resolver = NetResolver{}

// Resolve implements Resolver.
func (NetResolver) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// Service resolves servers to a country with an offline database first and an
// optional online fallback second. Results are cached in memory.
type Service struct {
	readerMu sync.RWMutex
	reader   Reader
	resolver Resolver
	opts     Options

	mu        sync.RWMutex
	ipCache   map[netip.Addr]ipCacheEntry
	hostCache map[string]hostCacheEntry

	onlineMu sync.RWMutex
	online   OnlineLocator
	now      func() time.Time
}

type ipCacheEntry struct {
	location Location
	expires  time.Time
}

type hostCacheEntry struct {
	resolved Resolved
	expires  time.Time
}

type locationVote struct {
	addr     netip.Addr
	location Location
}

// NewService builds a service. A nil resolver uses NetResolver. The caller
// owns reader and must close it when the service is no longer used.
func NewService(reader Reader, resolver Resolver, opts Options) *Service {
	if resolver == nil {
		resolver = NetResolver{}
	}
	return &Service{
		reader:    reader,
		resolver:  resolver,
		opts:      opts.withDefaults(),
		ipCache:   make(map[netip.Addr]ipCacheEntry),
		hostCache: make(map[string]hostCacheEntry),
		now:       time.Now,
	}
}

// SetOnlineLocator installs an optional fallback. Passing nil disables it.
func (s *Service) SetOnlineLocator(locator OnlineLocator) {
	s.onlineMu.Lock()
	s.online = locator
	s.onlineMu.Unlock()
}

// ReplaceReader atomically swaps the offline database. In-flight Lookup calls
// finish against the previous reader before the swap takes effect; the caller
// owns the returned reader and may close it once no lookups can still use it.
// Cached IP and host results are cleared so the next lookup sees the new
// database. A nil reader marks the database unavailable.
func (s *Service) ReplaceReader(next Reader) Reader {
	s.readerMu.Lock()
	previous := s.reader
	s.reader = next
	s.mu.Lock()
	s.ipCache = make(map[netip.Addr]ipCacheEntry)
	s.hostCache = make(map[string]hostCacheEntry)
	s.mu.Unlock()
	s.readerMu.Unlock()
	return previous
}

// Metadata returns a copy of the current database metadata, or the zero value
// when the service has no reader.
func (s *Service) Metadata() Metadata {
	s.readerMu.RLock()
	defer s.readerMu.RUnlock()
	if s.reader == nil {
		return Metadata{}
	}
	return s.reader.Metadata()
}

// Close swaps out and closes the current offline reader. It is safe to call
// more than once and does not affect the resolver or cache configuration.
func (s *Service) Close() error {
	previous := s.ReplaceReader(nil)
	if previous == nil {
		return nil
	}
	return previous.Close()
}

// Resolve returns the country category for server, which may be an IP address
// or a host name. Private and unresolved servers produce the synthetic naming
// codes instead of an error so one bad node never fails a job. Errors are
// reserved for reader failures, invalid reader configuration and caller
// cancellation.
func (s *Service) Resolve(ctx context.Context, server string) (Resolved, error) {
	host := normalizeHost(server)
	if host == "" {
		return unresolvedResult(KindInvalid), nil
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		return s.resolveIP(ctx, addr)
	}

	host = strings.ToLower(host)
	if resolved, ok := s.cachedHost(host); ok {
		return resolved, nil
	}

	resolved, err := s.resolveHost(ctx, host)
	if err != nil {
		return resolved, err
	}
	s.storeHost(host, resolved)
	return resolved, nil
}

func (s *Service) resolveIP(ctx context.Context, addr netip.Addr) (Resolved, error) {
	if err := ctx.Err(); err != nil {
		return unresolvedResult(KindInvalid), err
	}

	addr = addr.Unmap()
	kind := Classify(addr)
	if kind.IsLocal() {
		return Resolved{
			CountryCode: naming.CodePrivate,
			Source:      SourcePrivate,
			Kind:        kind,
			Address:     addr,
		}, nil
	}
	if !kind.IsPublic() {
		return Resolved{
			CountryCode: naming.CodeUnresolved,
			Source:      SourceUnresolved,
			Kind:        kind,
			Address:     addr,
		}, nil
	}

	location, found, err := s.lookup(addr)
	if err != nil {
		return Resolved{Kind: kind, Address: addr}, err
	}
	if !found {
		location, found, err = s.locateOnline(ctx, addr)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return Resolved{Kind: kind, Address: addr}, ctxErr
			}
		}
	}
	if found {
		return Resolved{
			CountryCode: location.CountryCode,
			Source:      location.Source,
			DBBuild:     location.DBBuild,
			Multi:       location.Multi,
			Kind:        kind,
			Address:     addr,
			Addresses:   []netip.Addr{addr},
		}, nil
	}
	return Resolved{
		CountryCode: naming.CodeUnknown,
		Source:      SourceUnknown,
		Kind:        kind,
		Address:     addr,
		Addresses:   []netip.Addr{addr},
	}, nil
}

func (s *Service) resolveHost(ctx context.Context, host string) (Resolved, error) {
	if isPrivateHost(host, s.opts.PrivateSuffixes) {
		return Resolved{
			CountryCode: naming.CodePrivate,
			Source:      SourcePrivate,
			Kind:        KindPrivate,
		}, nil
	}

	addrs, err := s.lookupDNS(ctx, host)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return unresolvedResult(KindInvalid), ctxErr
		}
		return unresolvedResult(KindInvalid), nil
	}
	return s.resolveAddresses(ctx, addrs)
}

func (s *Service) resolveAddresses(ctx context.Context, addrs []netip.Addr) (Resolved, error) {
	public := make([]netip.Addr, 0, len(addrs))
	seen := make(map[netip.Addr]struct{}, len(addrs))
	hasLocal := false

	for _, raw := range addrs {
		if !raw.IsValid() {
			continue
		}
		addr := raw.Unmap()
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}

		kind := Classify(addr)
		switch {
		case kind.IsLocal():
			hasLocal = true
		case kind.IsPublic():
			public = append(public, addr)
		}
	}

	if len(public) == 0 {
		if hasLocal {
			return Resolved{
				CountryCode: naming.CodePrivate,
				Source:      SourcePrivate,
				Kind:        KindPrivate,
			}, nil
		}
		return unresolvedResult(KindInvalid), nil
	}

	sort.Slice(public, func(i, j int) bool {
		return public[i].Less(public[j])
	})
	if len(public) > s.opts.MaxAddresses {
		public = public[:s.opts.MaxAddresses]
	}

	votes := make([]locationVote, 0, len(public))
	known := make(map[netip.Addr]struct{}, len(public))
	var firstErr error
	for _, addr := range public {
		if err := ctx.Err(); err != nil {
			return unresolvedResult(KindPublic), err
		}
		location, found, err := s.lookup(addr)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if !found {
			continue
		}
		known[addr] = struct{}{}
		votes = append(votes, locationVote{addr: addr, location: location})
	}

	if s.shouldUseOnline() {
		for _, addr := range public {
			if _, ok := known[addr]; ok {
				continue
			}
			location, found, err := s.locateOnline(ctx, addr)
			if err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return unresolvedResult(KindPublic), ctxErr
				}
				continue
			}
			if found {
				votes = append(votes, locationVote{addr: addr, location: location})
			}
		}
	}

	if len(votes) == 0 {
		if firstErr != nil {
			return Resolved{
				CountryCode: naming.CodeUnknown,
				Source:      SourceUnknown,
				Kind:        KindPublic,
				Address:     public[0],
				Addresses:   cloneAddrs(public),
			}, firstErr
		}
		return Resolved{
			CountryCode: naming.CodeUnknown,
			Source:      SourceUnknown,
			Kind:        KindPublic,
			Address:     public[0],
			Addresses:   cloneAddrs(public),
		}, nil
	}

	return aggregate(votes, public), nil
}

func (s *Service) lookupDNS(ctx context.Context, host string) ([]netip.Addr, error) {
	dnsCtx, cancel := context.WithTimeout(ctx, s.opts.DNSTimeout)
	defer cancel()
	return s.resolver.Resolve(dnsCtx, host)
}

// lookup reads one address from the offline database, using the IP cache
// first. Negative results are not cached here; the host cache covers repeated
// domain resolutions.
func (s *Service) lookup(addr netip.Addr) (Location, bool, error) {
	s.readerMu.RLock()
	if location, ok := s.cachedLocation(addr); ok {
		s.readerMu.RUnlock()
		return location, true, nil
	}
	reader := s.reader
	if reader == nil {
		s.readerMu.RUnlock()
		return Location{}, false, ErrNoReader
	}

	location, found, err := reader.Lookup(addr)
	if err != nil {
		s.readerMu.RUnlock()
		return Location{}, false, err
	}
	if !found {
		s.readerMu.RUnlock()
		return Location{}, false, nil
	}
	code := naming.NormalizeCountryCode(location.CountryCode)
	if code == "" {
		s.readerMu.RUnlock()
		return Location{}, false, nil
	}
	if _, ok := naming.CountryByAlpha2(code); !ok {
		s.readerMu.RUnlock()
		return Location{}, false, nil
	}
	location.CountryCode = code
	// Cache the result before releasing the reader lock so a concurrent
	// ReplaceReader cannot clear the cache and then be repopulated with a
	// location from the old database.
	s.storeLocation(addr, location)
	s.readerMu.RUnlock()
	return location, true, nil
}

func (s *Service) locateOnline(ctx context.Context, addr netip.Addr) (Location, bool, error) {
	if !s.opts.AllowOnlineFallback {
		return Location{}, false, nil
	}
	locator := s.onlineLocator()
	if locator == nil {
		return Location{}, false, nil
	}

	location, found, err := locator.Locate(ctx, addr)
	if err != nil || !found {
		return Location{}, false, err
	}
	code := naming.NormalizeCountryCode(location.CountryCode)
	if code == "" {
		return Location{}, false, nil
	}
	if _, ok := naming.CountryByAlpha2(code); !ok {
		return Location{}, false, nil
	}
	location.CountryCode = code
	if location.Source == "" {
		location.Source = SourceOnline
	}
	s.storeLocation(addr, location)
	return location, true, nil
}

func (s *Service) shouldUseOnline() bool {
	return s.opts.AllowOnlineFallback && s.onlineLocator() != nil
}

func (s *Service) onlineLocator() OnlineLocator {
	s.onlineMu.RLock()
	defer s.onlineMu.RUnlock()
	return s.online
}

func (s *Service) cachedLocation(addr netip.Addr) (Location, bool) {
	if s.opts.CacheTTL <= 0 {
		return Location{}, false
	}
	s.mu.RLock()
	entry, ok := s.ipCache[addr]
	s.mu.RUnlock()
	if !ok || !s.clock().Before(entry.expires) {
		return Location{}, false
	}
	return entry.location, true
}

func (s *Service) storeLocation(addr netip.Addr, location Location) {
	if s.opts.CacheTTL <= 0 {
		return
	}
	now := s.clock()
	s.mu.Lock()
	s.ipCache[addr] = ipCacheEntry{location: location, expires: now.Add(s.opts.CacheTTL)}
	s.mu.Unlock()
}

func (s *Service) cachedHost(host string) (Resolved, bool) {
	if s.opts.CacheTTL <= 0 {
		return Resolved{}, false
	}
	s.mu.RLock()
	entry, ok := s.hostCache[host]
	s.mu.RUnlock()
	if !ok || !s.clock().Before(entry.expires) {
		return Resolved{}, false
	}

	resolved := entry.resolved
	resolved.Addresses = cloneAddrs(resolved.Addresses)
	resolved.Cached = true
	return resolved, true
}

func (s *Service) storeHost(host string, resolved Resolved) {
	if s.opts.CacheTTL <= 0 {
		return
	}
	resolved.Addresses = cloneAddrs(resolved.Addresses)
	resolved.Cached = false
	now := s.clock()
	s.mu.Lock()
	s.hostCache[host] = hostCacheEntry{resolved: resolved, expires: now.Add(s.opts.CacheTTL)}
	s.mu.Unlock()
}

func (s *Service) clock() time.Time {
	if s.now == nil {
		return time.Now()
	}
	return s.now()
}

func aggregate(votes []locationVote, addresses []netip.Addr) Resolved {
	counts := make(map[string]int, len(votes))
	best := make(map[string]locationVote, len(votes))
	for _, vote := range votes {
		code := vote.location.CountryCode
		counts[code]++
		current, ok := best[code]
		if !ok || vote.addr.Less(current.addr) {
			best[code] = vote
		}
	}

	winner := ""
	maxCount := 0
	for code, count := range counts {
		if winner == "" ||
			count > maxCount ||
			(count == maxCount && best[code].addr.Less(best[winner].addr)) {
			winner = code
			maxCount = count
		}
	}

	selected := best[winner]
	return Resolved{
		CountryCode: winner,
		Source:      selected.location.Source,
		DBBuild:     selected.location.DBBuild,
		Multi:       len(counts) > 1 || selected.location.Multi,
		Kind:        KindPublic,
		Address:     selected.addr,
		Addresses:   cloneAddrs(addresses),
	}
}

func normalizeHost(server string) string {
	host := strings.TrimSpace(server)
	if host == "" {
		return ""
	}
	host = strings.TrimRight(host, ".")
	if len(host) >= 2 && host[0] == '[' && host[len(host)-1] == ']' {
		inner := host[1 : len(host)-1]
		if _, err := netip.ParseAddr(inner); err == nil {
			host = inner
		}
	}
	return host
}

func normalizeSuffixes(suffixes []string) []string {
	out := make([]string, 0, len(suffixes))
	seen := make(map[string]struct{}, len(suffixes))
	for _, raw := range suffixes {
		suffix := strings.ToLower(strings.TrimSpace(raw))
		suffix = strings.TrimPrefix(suffix, ".")
		if suffix == "" {
			continue
		}
		suffix = "." + suffix
		if _, ok := seen[suffix]; ok {
			continue
		}
		seen[suffix] = struct{}{}
		out = append(out, suffix)
	}
	return out
}

func isPrivateHost(host string, suffixes []string) bool {
	if host == "localhost" {
		return true
	}
	for _, suffix := range suffixes {
		if host == strings.TrimPrefix(suffix, ".") || strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

func unresolvedResult(kind Kind) Resolved {
	return Resolved{
		CountryCode: naming.CodeUnresolved,
		Source:      SourceUnresolved,
		Kind:        kind,
	}
}

func cloneAddrs(addrs []netip.Addr) []netip.Addr {
	if len(addrs) == 0 {
		return nil
	}
	return append([]netip.Addr(nil), addrs...)
}
