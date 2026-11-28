// Package adapter defines the neutral configuration model and the renderer
// registry shared by every output adapter.
//
// Adapters receive already parsed, named and validated nodes plus proxy groups,
// rules and rule-providers. They never read the database, configuration files or
// the network, and they never import the parser or store packages.
package adapter

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// DNSOptions controls the optional dns section.
type DNSOptions struct {
	Enable      bool
	Nameservers []string
	Fallback    []string
}

// Options carries renderer settings. Adapters ignore fields that do not apply
// to their output format.
type Options struct {
	MixedPort int
	AllowLAN  bool
	Mode      string
	LogLevel  string
	DNS       DNSOptions
}

// Node is one proxy endpoint in the neutral model. Credentials are only read
// from this value and must never be logged or copied into error messages.
type Node struct {
	Name string
	Type string
	// Server and Port are required for every supported protocol.
	Server string
	Port   int

	// Shadowsocks.
	Cipher     string
	Password   string
	Plugin     string
	PluginOpts map[string]string

	// VMess and VLESS.
	UUID    string
	AlterID int

	// Transport and TLS.
	Network string
	TLS     bool
	SNI     string
	WSPath  string
	WSHost  string
	// GRPCService is the gRPC service name for network=grpc.
	GRPCService string

	// VLESS.
	Flow              string
	Reality           bool
	RealityPublicKey  string
	RealityShortID    string
	ClientFingerprint string

	// UDP is informational; the mihomo adapter always emits udp: true.
	UDP bool
}

// ProxyGroup is a client proxy group. Names in Proxies must reference an
// existing node, another group, or DIRECT/REJECT/PASS.
type ProxyGroup struct {
	Name      string
	Type      string
	Proxies   []string
	URL       string
	Interval  int
	Tolerance int
	Strategy  string
}

// Rule is one routing rule. Type is the client rule type, Payload its match
// value and Target a group name or DIRECT/REJECT/PASS.
type Rule struct {
	Type      string
	Payload   string
	Target    string
	NoResolve bool
}

// RuleProvider describes one remote or local rule set.
type RuleProvider struct {
	Name     string
	Type     string
	Behavior string
	URL      string
	Path     string
	Interval int
}

// Input is the complete adapter input. Nodes, groups and rules keep their input
// order; only rule-providers are sorted by the adapter.
type Input struct {
	Nodes         []Node
	ProxyGroups   []ProxyGroup
	Rules         []Rule
	RuleProviders []RuleProvider
	Options       Options
}

// Adapter renders a complete configuration document.
type Adapter interface {
	// Name returns the registered name, for example "mihomo".
	Name() string
	// Render returns the complete configuration bytes.
	Render(ctx context.Context, in Input) ([]byte, error)
}

// ErrNotRegistered wraps an unknown adapter lookup.
var ErrNotRegistered = errors.New("adapter not registered")

var (
	registryMu sync.RWMutex
	registry   = make(map[string]Adapter)
)

// Register adds an adapter to the process registry. Names are case-sensitive
// and must be non-empty; registering the same name twice is an error.
func Register(a Adapter) error {
	if a == nil {
		return errors.New("adapter: nil adapter")
	}
	name := strings.TrimSpace(a.Name())
	if name == "" {
		return errors.New("adapter: empty name")
	}
	registryMu.Lock()
	defer registryMu.Unlock()
	if _, exists := registry[name]; exists {
		return fmt.Errorf("adapter %q already registered", name)
	}
	registry[name] = a
	return nil
}

// MustRegister is Register for package init functions.
func MustRegister(a Adapter) {
	if err := Register(a); err != nil {
		panic(err)
	}
}

// Get returns the adapter registered under name.
func Get(name string) (Adapter, error) {
	registryMu.RLock()
	a, ok := registry[name]
	registryMu.RUnlock()
	if ok {
		return a, nil
	}
	available := Names()
	suffix := "none"
	if len(available) > 0 {
		suffix = strings.Join(available, ", ")
	}
	return nil, fmt.Errorf("%w: %q (available: %s)", ErrNotRegistered, name, suffix)
}

// Names returns every registered adapter name in lexical order.
func Names() []string {
	registryMu.RLock()
	names := make([]string, 0, len(registry))
	for name := range registry {
		names = append(names, name)
	}
	registryMu.RUnlock()
	sort.Strings(names)
	return names
}
