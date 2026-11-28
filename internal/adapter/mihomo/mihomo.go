// Package mihomo renders the neutral adapter input as a Mihomo / Clash Party
// configuration.
package mihomo

import (
	"context"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"jms2c/internal/adapter"
)

// Name is the registered adapter name.
const Name = "mihomo"

// Adapter implements adapter.Adapter for Mihomo / Clash Party.
type Adapter struct{}

func init() {
	adapter.MustRegister(Adapter{})
}

// Name returns the registered adapter name.
func (Adapter) Name() string { return Name }

// Render renders the input. The output order is fixed so identical input always
// produces identical bytes.
func (a Adapter) Render(ctx context.Context, in adapter.Input) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(in.Nodes) == 0 {
		return nil, fmt.Errorf("adapter %s: no nodes to render", a.Name())
	}

	doc, err := buildDocument(in)
	if err != nil {
		return nil, fmt.Errorf("adapter %s: %w", a.Name(), err)
	}
	out, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("adapter %s: encode yaml: %w", a.Name(), err)
	}
	return out, nil
}

type dnsConfig struct {
	Enable      bool     `yaml:"enable"`
	Nameservers []string `yaml:"nameserver"`
	Fallback    []string `yaml:"fallback,omitempty"`
}

// configDoc is the fixed top-level structure. Field order is the output order.
type configDoc struct {
	MixedPort    int                           `yaml:"mixed-port"`
	AllowLAN     bool                          `yaml:"allow-lan"`
	Mode         string                        `yaml:"mode"`
	LogLevel     string                        `yaml:"log-level"`
	DNS          *dnsConfig                    `yaml:"dns,omitempty"`
	Proxies      []any                         `yaml:"proxies"`
	ProxyGroups  []proxyGroupOut               `yaml:"proxy-groups"`
	RuleProvider map[string]ruleProviderOutput `yaml:"rule-providers,omitempty"`
	Rules        []string                      `yaml:"rules"`
}

type ssProxyOut struct {
	Name       string            `yaml:"name"`
	Type       string            `yaml:"type"`
	Server     string            `yaml:"server"`
	Port       int               `yaml:"port"`
	Cipher     string            `yaml:"cipher"`
	Password   string            `yaml:"password"`
	UDP        bool              `yaml:"udp"`
	Plugin     string            `yaml:"plugin,omitempty"`
	PluginOpts map[string]string `yaml:"plugin-opts,omitempty"`
}

type vmessProxyOut struct {
	Name       string     `yaml:"name"`
	Type       string     `yaml:"type"`
	Server     string     `yaml:"server"`
	Port       int        `yaml:"port"`
	UUID       string     `yaml:"uuid"`
	AlterID    int        `yaml:"alterId"`
	Cipher     string     `yaml:"cipher"`
	UDP        bool       `yaml:"udp"`
	TLS        bool       `yaml:"tls,omitempty"`
	ServerName string     `yaml:"servername,omitempty"`
	Network    string     `yaml:"network,omitempty"`
	WSOpts     *wsOptions `yaml:"ws-opts,omitempty"`
	GRPCOpts   *grpcOpts  `yaml:"grpc-opts,omitempty"`
}

type vlessProxyOut struct {
	Name              string       `yaml:"name"`
	Type              string       `yaml:"type"`
	Server            string       `yaml:"server"`
	Port              int          `yaml:"port"`
	UUID              string       `yaml:"uuid"`
	UDP               bool         `yaml:"udp"`
	Network           string       `yaml:"network,omitempty"`
	TLS               bool         `yaml:"tls,omitempty"`
	Flow              string       `yaml:"flow,omitempty"`
	ServerName        string       `yaml:"servername,omitempty"`
	ClientFingerprint string       `yaml:"client-fingerprint,omitempty"`
	RealityOpts       *realityOpts `yaml:"reality-opts,omitempty"`
	WSOpts            *wsOptions   `yaml:"ws-opts,omitempty"`
	GRPCOpts          *grpcOpts    `yaml:"grpc-opts,omitempty"`
}

type wsOptions struct {
	Path    string            `yaml:"path"`
	Headers map[string]string `yaml:"headers,omitempty"`
}

type grpcOpts struct {
	ServiceName string `yaml:"grpc-service-name"`
}

type realityOpts struct {
	PublicKey string `yaml:"public-key"`
	ShortID   string `yaml:"short-id,omitempty"`
}

type proxyGroupOut struct {
	Name      string   `yaml:"name"`
	Type      string   `yaml:"type"`
	Proxies   []string `yaml:"proxies"`
	URL       string   `yaml:"url,omitempty"`
	Interval  int      `yaml:"interval,omitempty"`
	Tolerance int      `yaml:"tolerance,omitempty"`
	Strategy  string   `yaml:"strategy,omitempty"`
}

type ruleProviderOutput struct {
	Type     string `yaml:"type"`
	Behavior string `yaml:"behavior"`
	URL      string `yaml:"url,omitempty"`
	Path     string `yaml:"path,omitempty"`
	Interval int    `yaml:"interval,omitempty"`
}

var (
	builtinTargets = map[string]bool{
		"DIRECT": true,
		"REJECT": true,
		"PASS":   true,
	}
	groupTypes = map[string]bool{
		"select":       true,
		"url-test":     true,
		"fallback":     true,
		"load-balance": true,
	}
	noResolveTypes = map[string]bool{
		"IP-CIDR":     true,
		"IP-CIDR6":    true,
		"GEOIP":       true,
		"SRC-IP-CIDR": true,
	}
)

func buildDocument(in adapter.Input) (configDoc, error) {
	opts, err := normalizeOptions(in.Options)
	if err != nil {
		return configDoc{}, err
	}

	proxies, nodeNames, err := buildProxies(in.Nodes)
	if err != nil {
		return configDoc{}, err
	}
	groups, groupNames, err := buildGroups(in.ProxyGroups, nodeNames)
	if err != nil {
		return configDoc{}, err
	}
	providers, providerNames, err := buildRuleProviders(in.RuleProviders)
	if err != nil {
		return configDoc{}, err
	}
	rules, err := buildRules(in.Rules, groupNames, providerNames)
	if err != nil {
		return configDoc{}, err
	}

	doc := configDoc{
		MixedPort:   opts.MixedPort,
		AllowLAN:    opts.AllowLAN,
		Mode:        opts.Mode,
		LogLevel:    opts.LogLevel,
		Proxies:     proxies,
		ProxyGroups: groups,
		Rules:       rules,
	}
	if opts.DNS.Enable {
		doc.DNS = &dnsConfig{
			Enable:      true,
			Nameservers: opts.DNS.Nameservers,
			Fallback:    opts.DNS.Fallback,
		}
	}
	if len(providers) > 0 {
		doc.RuleProvider = providers
	}
	return doc, nil
}

func normalizeOptions(in adapter.Options) (adapter.Options, error) {
	out := in
	if out.MixedPort == 0 {
		out.MixedPort = 7890
	}
	if out.MixedPort < 1 || out.MixedPort > 65535 {
		return adapter.Options{}, fmt.Errorf("invalid mixed-port %d", out.MixedPort)
	}
	if strings.TrimSpace(out.Mode) == "" {
		out.Mode = "rule"
	}
	out.Mode = strings.ToLower(strings.TrimSpace(out.Mode))
	switch out.Mode {
	case "rule", "global", "direct":
	default:
		return adapter.Options{}, fmt.Errorf("invalid mode %q", in.Mode)
	}
	if strings.TrimSpace(out.LogLevel) == "" {
		out.LogLevel = "info"
	}
	out.LogLevel = strings.ToLower(strings.TrimSpace(out.LogLevel))
	switch out.LogLevel {
	case "silent", "error", "warning", "info", "debug":
	default:
		return adapter.Options{}, fmt.Errorf("invalid log-level %q", in.LogLevel)
	}
	if out.DNS.Enable {
		out.DNS.Nameservers = cleanList(out.DNS.Nameservers)
		if len(out.DNS.Nameservers) == 0 {
			out.DNS.Nameservers = []string{"223.5.5.5", "119.29.29.29"}
		}
		out.DNS.Fallback = cleanList(out.DNS.Fallback)
	}
	return out, nil
}

func buildProxies(nodes []adapter.Node) ([]any, map[string]bool, error) {
	proxies := make([]any, 0, len(nodes))
	names := make(map[string]bool, len(nodes))
	for i, node := range nodes {
		position := fmt.Sprintf("proxies[%d]", i)
		name := node.Name
		if strings.TrimSpace(name) == "" {
			return nil, nil, fmt.Errorf("%s: empty node name", position)
		}
		if names[name] {
			return nil, nil, fmt.Errorf("%s %q: duplicate node name", position, name)
		}
		names[name] = true

		proxy, err := buildProxy(node, position)
		if err != nil {
			return nil, nil, err
		}
		proxies = append(proxies, proxy)
	}
	return proxies, names, nil
}

func buildProxy(node adapter.Node, position string) (any, error) {
	server := strings.TrimSpace(node.Server)
	if server == "" {
		return nil, fmt.Errorf("%s %q: missing server", position, node.Name)
	}
	if node.Port < 1 || node.Port > 65535 {
		return nil, fmt.Errorf("%s %q: invalid port", position, node.Name)
	}

	switch strings.ToLower(strings.TrimSpace(node.Type)) {
	case "ss":
		if strings.TrimSpace(node.Cipher) == "" {
			return nil, fmt.Errorf("%s %q: missing cipher", position, node.Name)
		}
		if node.Password == "" {
			return nil, fmt.Errorf("%s %q: missing password", position, node.Name)
		}
		out := ssProxyOut{
			Name:     node.Name,
			Type:     "ss",
			Server:   server,
			Port:     node.Port,
			Cipher:   strings.TrimSpace(node.Cipher),
			Password: node.Password,
			UDP:      true,
			Plugin:   strings.TrimSpace(node.Plugin),
		}
		if len(node.PluginOpts) > 0 {
			opts := make(map[string]string, len(node.PluginOpts))
			for key, value := range node.PluginOpts {
				opts[key] = value
			}
			out.PluginOpts = opts
		}
		return out, nil

	case "vmess":
		if strings.TrimSpace(node.UUID) == "" {
			return nil, fmt.Errorf("%s %q: missing uuid", position, node.Name)
		}
		out := vmessProxyOut{
			Name:    node.Name,
			Type:    "vmess",
			Server:  server,
			Port:    node.Port,
			UUID:    strings.TrimSpace(node.UUID),
			AlterID: node.AlterID,
			Cipher:  "auto",
			UDP:     true,
			TLS:     node.TLS,
			Network: strings.ToLower(strings.TrimSpace(node.Network)),
		}
		if node.TLS {
			out.ServerName = serverName(node, server)
		}
		switch out.Network {
		case "ws":
			out.WSOpts = wsOptionsFor(node)
		case "grpc":
			out.GRPCOpts = grpcOptionsFor(node)
		}
		return out, nil

	case "vless":
		if strings.TrimSpace(node.UUID) == "" {
			return nil, fmt.Errorf("%s %q: missing uuid", position, node.Name)
		}
		out := vlessProxyOut{
			Name:    node.Name,
			Type:    "vless",
			Server:  server,
			Port:    node.Port,
			UUID:    strings.TrimSpace(node.UUID),
			UDP:     true,
			Network: strings.ToLower(strings.TrimSpace(node.Network)),
			TLS:     node.TLS,
			Flow:    strings.TrimSpace(node.Flow),
		}
		if node.TLS {
			out.ServerName = serverName(node, server)
		}
		out.ClientFingerprint = strings.TrimSpace(node.ClientFingerprint)
		if out.ClientFingerprint == "" && node.TLS {
			out.ClientFingerprint = "chrome"
		}
		if node.Reality || strings.TrimSpace(node.RealityPublicKey) != "" {
			publicKey := strings.TrimSpace(node.RealityPublicKey)
			if publicKey == "" {
				return nil, fmt.Errorf("%s %q: reality public key is required", position, node.Name)
			}
			out.RealityOpts = &realityOpts{
				PublicKey: publicKey,
				ShortID:   strings.TrimSpace(node.RealityShortID),
			}
		}
		switch out.Network {
		case "ws":
			out.WSOpts = wsOptionsFor(node)
		case "grpc":
			out.GRPCOpts = grpcOptionsFor(node)
		}
		return out, nil
	}
	return nil, fmt.Errorf("%s %q: unsupported proxy type %q", position, node.Name, node.Type)
}

func serverName(node adapter.Node, server string) string {
	if sni := strings.TrimSpace(node.SNI); sni != "" {
		return sni
	}
	return server
}

func wsOptionsFor(node adapter.Node) *wsOptions {
	path := strings.TrimSpace(node.WSPath)
	if path == "" {
		path = "/"
	}
	out := &wsOptions{Path: path}
	if host := strings.TrimSpace(node.WSHost); host != "" {
		out.Headers = map[string]string{"Host": host}
	}
	return out
}

func grpcOptionsFor(node adapter.Node) *grpcOpts {
	service := strings.TrimSpace(node.GRPCService)
	if service == "" {
		return nil
	}
	return &grpcOpts{ServiceName: service}
}

func buildGroups(in []adapter.ProxyGroup, nodeNames map[string]bool) ([]proxyGroupOut, map[string]bool, error) {
	groupNames := make(map[string]bool, len(in))
	for i, group := range in {
		name := group.Name
		if strings.TrimSpace(name) == "" {
			return nil, nil, fmt.Errorf("proxy-groups[%d]: empty group name", i)
		}
		if groupNames[name] {
			return nil, nil, fmt.Errorf("proxy-groups[%d] %q: duplicate group name", i, name)
		}
		groupNames[name] = true
	}

	out := make([]proxyGroupOut, 0, len(in))
	graph := make(map[string][]string, len(in))
	for i, group := range in {
		position := fmt.Sprintf("proxy-groups[%d]", i)
		groupType := strings.ToLower(strings.TrimSpace(group.Type))
		if !groupTypes[groupType] {
			return nil, nil, fmt.Errorf("%s %q: unsupported group type %q", position, group.Name, group.Type)
		}
		members := cleanList(group.Proxies)
		if len(members) == 0 {
			return nil, nil, fmt.Errorf("%s %q: empty group", position, group.Name)
		}
		for _, member := range members {
			if member == group.Name {
				return nil, nil, fmt.Errorf("%s %q: group references itself", position, group.Name)
			}
			if nodeNames[member] || groupNames[member] || builtinTargets[member] {
				if groupNames[member] {
					graph[group.Name] = append(graph[group.Name], member)
				}
				continue
			}
			return nil, nil, fmt.Errorf("%s %q: unknown proxy %q", position, group.Name, member)
		}

		item := proxyGroupOut{
			Name:    group.Name,
			Type:    groupType,
			Proxies: members,
		}
		switch groupType {
		case "url-test", "fallback":
			item.URL = strings.TrimSpace(group.URL)
			if item.URL == "" {
				item.URL = "http://www.gstatic.com/generate_204"
			}
			item.Interval = group.Interval
			if item.Interval <= 0 {
				item.Interval = 300
			}
			if group.Tolerance > 0 {
				item.Tolerance = group.Tolerance
			}
		case "load-balance":
			item.Strategy = strings.TrimSpace(group.Strategy)
		}
		out = append(out, item)
	}

	if err := detectGroupCycle(graph); err != nil {
		return nil, nil, err
	}
	return out, groupNames, nil
}

func detectGroupCycle(graph map[string][]string) error {
	const (
		unvisited = 0
		visiting  = 1
		done      = 2
	)
	state := make(map[string]int, len(graph))
	var walk func(string, []string) error
	walk = func(name string, stack []string) error {
		switch state[name] {
		case visiting:
			return fmt.Errorf("proxy group cycle: %s", strings.Join(append(stack, name), " -> "))
		case done:
			return nil
		}
		state[name] = visiting
		for _, next := range graph[name] {
			if err := walk(next, append(stack, name)); err != nil {
				return err
			}
		}
		state[name] = done
		return nil
	}
	for name := range graph {
		if err := walk(name, nil); err != nil {
			return err
		}
	}
	return nil
}

func buildRuleProviders(in []adapter.RuleProvider) (map[string]ruleProviderOutput, map[string]bool, error) {
	out := make(map[string]ruleProviderOutput, len(in))
	names := make(map[string]bool, len(in))
	for i, provider := range in {
		position := fmt.Sprintf("rule-providers[%d]", i)
		name := strings.TrimSpace(provider.Name)
		if name == "" {
			return nil, nil, fmt.Errorf("%s: empty provider name", position)
		}
		if names[name] {
			return nil, nil, fmt.Errorf("%s %q: duplicate provider name", position, name)
		}
		names[name] = true

		item := ruleProviderOutput{
			Type:     strings.ToLower(strings.TrimSpace(provider.Type)),
			Behavior: strings.ToLower(strings.TrimSpace(provider.Behavior)),
			URL:      strings.TrimSpace(provider.URL),
			Path:     strings.TrimSpace(provider.Path),
			Interval: provider.Interval,
		}
		switch item.Type {
		case "http", "file":
		default:
			return nil, nil, fmt.Errorf("%s %q: unsupported provider type %q", position, name, provider.Type)
		}
		switch item.Behavior {
		case "domain", "ipcidr", "classical":
		default:
			return nil, nil, fmt.Errorf("%s %q: unsupported provider behavior %q", position, name, provider.Behavior)
		}
		if item.Type == "http" && item.URL == "" {
			return nil, nil, fmt.Errorf("%s %q: missing provider url", position, name)
		}
		if item.Type == "file" && item.Path == "" {
			return nil, nil, fmt.Errorf("%s %q: missing provider path", position, name)
		}
		if item.Interval < 0 {
			return nil, nil, fmt.Errorf("%s %q: invalid provider interval", position, name)
		}
		out[name] = item
	}
	return out, names, nil
}

func buildRules(in []adapter.Rule, groupNames, providerNames map[string]bool) ([]string, error) {
	out := make([]string, 0, len(in)+1)
	hasMatch := false
	for i, rule := range in {
		position := fmt.Sprintf("rules[%d]", i)
		ruleType := strings.ToUpper(strings.TrimSpace(rule.Type))
		target := strings.TrimSpace(rule.Target)
		payload := strings.TrimSpace(rule.Payload)

		if ruleType == "" {
			return nil, fmt.Errorf("%s: empty rule type", position)
		}
		if ruleType == "FINAL" {
			ruleType = "MATCH"
		}
		if target == "" {
			return nil, fmt.Errorf("%s %s: empty rule target", position, ruleType)
		}
		if !groupNames[target] && !builtinTargets[target] {
			return nil, fmt.Errorf("%s %s: unknown rule target %q", position, ruleType, target)
		}
		if ruleType == "RULE-SET" {
			if payload == "" {
				return nil, fmt.Errorf("%s RULE-SET: empty provider name", position)
			}
			if !providerNames[payload] {
				return nil, fmt.Errorf("%s RULE-SET: unknown rule-provider %q", position, payload)
			}
		}
		if ruleType == "MATCH" {
			hasMatch = true
			out = append(out, "MATCH,"+target)
			continue
		}
		if payload == "" {
			return nil, fmt.Errorf("%s %s: empty rule payload", position, ruleType)
		}
		line := ruleType + "," + payload + "," + target
		if rule.NoResolve && noResolveTypes[ruleType] {
			line += ",no-resolve"
		}
		out = append(out, line)
	}
	if !hasMatch {
		out = append(out, "MATCH,DIRECT")
	}
	return out, nil
}

func cleanList(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			out = append(out, value)
		}
	}
	return out
}
