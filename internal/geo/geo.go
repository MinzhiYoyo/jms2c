// Package geo resolves the country of a proxy server from an offline MMDB
// database. DNS is performed through an injectable Resolver; no third-party
// HTTP service is contacted. An optional OnlineLocator hook exists but stays
// nil unless the caller enables it and supplies an implementation. The package
// does not read configuration, jobs or storage.
package geo

import (
	"context"
	"net/netip"
	"time"
)

// Kind classifies an IP address before it is used for a country lookup.
type Kind int

const (
	// KindInvalid is the zero value and reports an invalid address.
	KindInvalid Kind = iota
	// KindPublic is a globally routable address eligible for a geo lookup.
	KindPublic
	// KindPrivate is an RFC 1918 / RFC 4193 private address.
	KindPrivate
	// KindLoopback is a loopback address.
	KindLoopback
	// KindLinkLocal is an IPv4 169.254.0.0/16 or IPv6 fe80::/10 address.
	KindLinkLocal
	// KindUnspecified is the all-zero address.
	KindUnspecified
	// KindMulticast is an IPv4 224.0.0.0/4 or IPv6 ff00::/8 address.
	KindMulticast
	// KindDocumentation is a documentation-only address such as 192.0.2.0/24.
	KindDocumentation
	// KindCGNAT is the IPv4 carrier-grade NAT range 100.64.0.0/10.
	KindCGNAT
	// KindReserved is a reserved or otherwise non-public address.
	KindReserved
	// KindBenchmark is a benchmarking range such as 198.18.0.0/15.
	KindBenchmark
)

// String returns the lower-case name of the classification.
func (k Kind) String() string {
	switch k {
	case KindPublic:
		return "public"
	case KindPrivate:
		return "private"
	case KindLoopback:
		return "loopback"
	case KindLinkLocal:
		return "link-local"
	case KindUnspecified:
		return "unspecified"
	case KindMulticast:
		return "multicast"
	case KindDocumentation:
		return "documentation"
	case KindCGNAT:
		return "cgnat"
	case KindReserved:
		return "reserved"
	case KindBenchmark:
		return "benchmark"
	default:
		return "invalid"
	}
}

// IsPublic reports whether the address may be looked up in a geo database.
func (k Kind) IsPublic() bool {
	return k == KindPublic
}

// IsLocal reports whether the address belongs to a private or local network.
// The service maps these addresses to the private naming category and never
// sends them to an online service. Documentation, reserved, benchmark and
// multicast addresses are not local networks; the service drops them instead.
func (k Kind) IsLocal() bool {
	switch k {
	case KindPrivate, KindLoopback, KindLinkLocal, KindCGNAT:
		return true
	}
	return false
}

// Location is one country lookup result. Source identifies the data provider
// ("dbip" or "geolite2"); DBBuild is the MMDB build epoch in seconds.
type Location struct {
	CountryCode string
	Source      string
	DBBuild     int64
	Multi       bool
}

// Metadata describes an opened MMDB database. Source is the normalized
// provider name derived from DatabaseType.
type Metadata struct {
	DatabaseType string
	BuildEpoch   int64
	IPVersion    int
	Source       string
	Description  map[string]string
	Languages    []string
	NodeCount    int
	RecordSize   int
}

// BuildTime returns the database build time.
func (m Metadata) BuildTime() time.Time {
	return time.Unix(m.BuildEpoch, 0)
}

// Reader is the offline country database used by Service.
type Reader interface {
	Lookup(netip.Addr) (Location, bool, error)
	Metadata() Metadata
	Close() error
}

// Resolver resolves a host name to its A and AAAA addresses. It exists so the
// service can be tested without real DNS.
type Resolver interface {
	Resolve(ctx context.Context, host string) ([]netip.Addr, error)
}

// OnlineLocator is an optional online fallback. Service never implements one
// itself and only calls it for public addresses when AllowOnlineFallback is
// enabled.
type OnlineLocator interface {
	Locate(ctx context.Context, addr netip.Addr) (Location, bool, error)
}

// Source names stored in Location.Source and Resolved.Source.
const (
	SourceDBIP       = "dbip"
	SourceGeoLite2   = "geolite2"
	SourceOnline     = "online"
	SourcePrivate    = "private"
	SourceUnresolved = "unresolved"
	SourceUnknown    = "unknown"
)

// Resolved is the outcome for one server. CountryCode is an ISO alpha-2 code
// or one of naming.CodeUnknown, naming.CodePrivate, naming.CodeUnresolved and
// naming.CodeMulti.
//
// Address is the selected (or smallest) address for a public result;
// Addresses holds every public address considered, in ascending order.
type Resolved struct {
	CountryCode string
	Source      string
	DBBuild     int64
	Multi       bool
	Kind        Kind
	Address     netip.Addr
	Addresses   []netip.Addr
	// Cached reports that a host result came from the in-memory host cache.
	Cached bool
}

var (
	documentationPrefixes = [...]netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("3fff::/20"),
	}
	benchmarkPrefixes = [...]netip.Prefix{
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("2001:2::/48"),
	}
	reservedPrefixes = [...]netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("100::/64"),
		netip.MustParsePrefix("2001:10::/28"),
		netip.MustParsePrefix("2001:20::/28"),
	}
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
)

// Classify returns the address category. IPv4-mapped IPv6 addresses are
// unmapped first so they behave exactly like their IPv4 counterpart.
func Classify(addr netip.Addr) Kind {
	if !addr.IsValid() {
		return KindInvalid
	}
	addr = addr.Unmap()
	switch {
	case addr.IsUnspecified():
		return KindUnspecified
	case addr.IsLoopback():
		return KindLoopback
	case addr.IsMulticast():
		return KindMulticast
	case addr.IsLinkLocalUnicast():
		return KindLinkLocal
	case addr.IsPrivate():
		return KindPrivate
	case cgnatPrefix.Contains(addr):
		return KindCGNAT
	case containsPrefix(documentationPrefixes[:], addr):
		return KindDocumentation
	case containsPrefix(benchmarkPrefixes[:], addr):
		return KindBenchmark
	case containsPrefix(reservedPrefixes[:], addr):
		return KindReserved
	}
	return KindPublic
}

func containsPrefix(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}
