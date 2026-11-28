package parser

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type ProxyNode struct {
	Name         string   `yaml:"name"`
	OriginalName string   `yaml:"-"`
	Aliases      []string `yaml:"-"`
	Type         string   `yaml:"type"`
	Server       string   `yaml:"server"`
	Port         int      `yaml:"port"`
	Cipher       string   `yaml:"cipher,omitempty"`
	Password     string   `yaml:"password,omitempty"`
	UUID         string   `yaml:"uuid,omitempty"`
	AlterID      int      `yaml:"alterId,omitempty"`
	Network      string   `yaml:"network,omitempty"`
	TLS          bool     `yaml:"tls,omitempty"`
	UDP          bool     `yaml:"udp,omitempty"`
	WSPath       string   `yaml:"ws-path,omitempty"`
	WSHost       string   `yaml:"ws-host,omitempty"`
	GRPCService  string   `yaml:"grpc-service,omitempty"`
	Flow         string   `yaml:"flow,omitempty"`
	Servername   string   `yaml:"servername,omitempty"`
	Fingerprint  string   `yaml:"client-fingerprint,omitempty"`
	PublicKey    string   `yaml:"-"`
	ShortID      string   `yaml:"-"`
	Reality      bool     `yaml:"-"`

	// Plugin and PluginOpts are the Shadowsocks plugin name and options. They
	// are copied verbatim from SIP002 query parameters.
	Plugin     string            `yaml:"plugin,omitempty"`
	PluginOpts map[string]string `yaml:"plugin-opts,omitempty"`

	// RawLine and RawJSON preserve upstream content for job_nodes. They are
	// deliberately excluded from YAML and never used by the renderer.
	RawLine string `yaml:"-"`
	RawJSON string `yaml:"-"`
}

// SubscriptionFetch is one subscription response with the metadata the
// upstream.subscription.fetch audit row needs. Raw is only populated after a
// successful decode; failed fetches deliberately do not retain a body.
type SubscriptionFetch struct {
	Nodes       []ProxyNode
	Raw         []byte
	StatusCode  int
	ContentType string
	Bytes       int64
	Duration    time.Duration
	// Skipped counts non-empty lines that were an unsupported protocol or
	// failed to parse. They never enter the node inventory.
	Skipped int
}

var (
	// ErrSubscriptionTooLarge marks a response over maxBytes. Audit maps it to
	// reason=too_large.
	ErrSubscriptionTooLarge = errors.New("subscription response exceeds size limit")
	// ErrSubscriptionDecode marks a body that is not base64 or whose decoded
	// content cannot be parsed. Audit maps it to reason=decode.
	ErrSubscriptionDecode = errors.New("failed to decode subscription")
)

// SubscriptionHTTPError reports a non-200 subscription response.
type SubscriptionHTTPError struct {
	StatusCode int
}

func (e *SubscriptionHTTPError) Error() string {
	return fmt.Sprintf("unexpected subscription status %d", e.StatusCode)
}

func FetchSubscription(url string) ([]ProxyNode, error) {
	return FetchSubscriptionWith(context.Background(), http.DefaultClient, url, 0)
}

func FetchSubscriptionWith(ctx context.Context, client *http.Client, url string, maxBytes int64) ([]ProxyNode, error) {
	fetch, err := FetchSubscriptionRawWith(ctx, client, url, maxBytes)
	return fetch.Nodes, err
}

// FetchSubscriptionRawWith is the v0.7 fetch entry point. It keeps the raw
// response body so the job can write it to the audit blob store and exposes the
// upstream status, content type, byte count and duration.
func FetchSubscriptionRawWith(ctx context.Context, client *http.Client, url string, maxBytes int64) (fetch SubscriptionFetch, err error) {
	started := time.Now()
	defer func() { fetch.Duration = time.Since(started) }()

	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fetch, fmt.Errorf("failed to build subscription request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fetch, fmt.Errorf("failed to fetch subscription: %w", err)
	}
	defer resp.Body.Close()

	fetch.StatusCode = resp.StatusCode
	fetch.ContentType = strings.TrimSpace(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK {
		return fetch, &SubscriptionHTTPError{StatusCode: resp.StatusCode}
	}

	var body []byte
	if maxBytes > 0 {
		lr := io.LimitReader(resp.Body, maxBytes+1)
		body, err = io.ReadAll(lr)
		if err == nil && int64(len(body)) > maxBytes {
			fetch.Bytes = int64(len(body))
			return fetch, fmt.Errorf("%w: %d bytes", ErrSubscriptionTooLarge, maxBytes)
		}
	} else {
		body, err = io.ReadAll(resp.Body)
	}
	if err != nil {
		return fetch, fmt.Errorf("failed to read subscription response: %w", err)
	}
	fetch.Bytes = int64(len(body))

	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(body)))
	if err != nil {
		return fetch, fmt.Errorf("%w: %v", ErrSubscriptionDecode, err)
	}

	lines := strings.Split(strings.TrimSpace(string(decoded)), "\n")
	nodes := make([]ProxyNode, 0, len(lines))
	skipped := 0

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		var node ProxyNode
		var parseErr error

		if strings.HasPrefix(line, "ss://") {
			node, parseErr = parseSSLink(line)
		} else if strings.HasPrefix(line, "vmess://") {
			node, parseErr = parseVmessLink(line)
		} else if strings.HasPrefix(line, "vless://") {
			node, parseErr = parseVlessLink(line)
		} else {
			skipped++
			continue
		}

		if parseErr != nil {
			skipped++
			continue
		}

		nodes = append(nodes, node)
	}

	fetch.Nodes = nodes
	fetch.Raw = body
	fetch.Skipped = skipped
	return fetch, nil
}

// parseSSLink accepts both SIP002 (ss://base64(method:password)@host:port) and
// the legacy fully-base64 form (ss://base64(method:password@host:port)).
func parseSSLink(link string) (ProxyNode, error) {
	rawLine := link
	rest := strings.TrimPrefix(link, "ss://")

	var fragment string
	if idx := strings.Index(rest, "#"); idx != -1 {
		fragment = rest[idx+1:]
		rest = rest[:idx]
	}
	var rawQuery string
	if idx := strings.Index(rest, "?"); idx != -1 {
		rawQuery = rest[idx+1:]
		rest = rest[:idx]
	}

	var (
		cipher     string
		password   string
		serverPort string
	)
	if at := strings.LastIndex(rest, "@"); at != -1 {
		userinfo := rest[:at]
		serverPort = rest[at+1:]
		if decoded, err := decodeBase64Loose(userinfo); err == nil {
			userinfo = string(decoded)
		} else if unescaped, uerr := url.PathUnescape(userinfo); uerr == nil {
			userinfo = unescaped
		}
		parts := strings.SplitN(userinfo, ":", 2)
		if len(parts) != 2 {
			return ProxyNode{}, fmt.Errorf("invalid ss format: missing cipher:password")
		}
		cipher, password = parts[0], parts[1]
	} else {
		decoded, err := decodeBase64Loose(rest)
		if err != nil {
			return ProxyNode{}, fmt.Errorf("failed to decode ss link: %w", err)
		}
		decodedText := string(decoded)
		atIdx := strings.LastIndex(decodedText, "@")
		if atIdx == -1 {
			return ProxyNode{}, fmt.Errorf("invalid ss format: missing @server:port")
		}
		parts := strings.SplitN(decodedText[:atIdx], ":", 2)
		if len(parts) != 2 {
			return ProxyNode{}, fmt.Errorf("invalid ss format: missing cipher:password")
		}
		cipher, password = parts[0], parts[1]
		serverPort = decodedText[atIdx+1:]
	}

	host, portStr, err := splitHostPort(serverPort)
	if err != nil {
		return ProxyNode{}, fmt.Errorf("invalid ss server:port: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return ProxyNode{}, fmt.Errorf("invalid ss port: %w", err)
	}

	name, err := url.PathUnescape(strings.TrimSpace(fragment))
	if err != nil || strings.TrimSpace(name) == "" {
		name = fmt.Sprintf("%s:%d", host, port)
	}
	plugin, pluginOpts := parseSSPlugin(queryValue(rawQuery, "plugin"))

	return ProxyNode{
		Name:         name,
		OriginalName: name,
		Type:         "ss",
		Server:       host,
		Port:         port,
		Cipher:       cipher,
		Password:     password,
		UDP:          parseBoolValue(queryValue(rawQuery, "udp")),
		Plugin:       plugin,
		PluginOpts:   pluginOpts,
		RawLine:      rawLine,
		RawJSON:      ssRawJSON(cipher, password, plugin, pluginOpts),
	}, nil
}

func decodeBase64Loose(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	for _, encoding := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if decoded, err := encoding.DecodeString(value); err == nil {
			return decoded, nil
		}
	}
	return nil, fmt.Errorf("invalid base64")
}

// queryValue reads one raw query parameter without letting semicolons in a
// SIP002 plugin value be treated as parameter separators.
func queryValue(rawQuery, key string) string {
	for _, part := range strings.Split(rawQuery, "&") {
		name, value, ok := strings.Cut(part, "=")
		if !ok || name != key {
			continue
		}
		if unescaped, err := url.QueryUnescape(value); err == nil {
			return unescaped
		}
		return value
	}
	return ""
}

// parseSSPlugin splits the SIP002 plugin value, for example
// "obfs-local;obfs=http;obfs-host=example.com".
func parseSSPlugin(raw string) (string, map[string]string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	parts := strings.Split(raw, ";")
	name := strings.TrimSpace(parts[0])
	opts := make(map[string]string)
	for _, part := range parts[1:] {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			key, value = part, ""
		}
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		opts[key] = strings.TrimSpace(value)
	}
	if len(opts) == 0 {
		opts = nil
	}
	return name, opts
}

// ssRawJSON stores the decoded credential object for re-parsing later.
func ssRawJSON(cipher, password, plugin string, pluginOpts map[string]string) string {
	obj := map[string]any{
		"cipher":   cipher,
		"password": password,
	}
	if plugin != "" {
		obj["plugin"] = plugin
	}
	if len(pluginOpts) > 0 {
		obj["plugin_opts"] = pluginOpts
	}
	encoded, err := json.Marshal(obj)
	if err != nil {
		return ""
	}
	return string(encoded)
}

func parseBoolValue(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

type vmessJSON struct {
	PS   string      `json:"ps"`
	Port interface{} `json:"port"`
	ID   string      `json:"id"`
	AID  int         `json:"aid"`
	Net  string      `json:"net"`
	TLS  string      `json:"tls"`
	Add  string      `json:"add"`
	Host string      `json:"host"`
	Path string      `json:"path"`
	SNI  string      `json:"sni"`
	UDP  bool        `json:"udp"`
}

func parseVmessLink(link string) (ProxyNode, error) {
	rawLine := link
	link = strings.TrimPrefix(link, "vmess://")

	decoded, err := base64.StdEncoding.DecodeString(link)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(link)
		if err != nil {
			return ProxyNode{}, fmt.Errorf("failed to decode vmess link: %w", err)
		}
	}

	var vj vmessJSON
	if err := json.Unmarshal(decoded, &vj); err != nil {
		return ProxyNode{}, fmt.Errorf("failed to parse vmess JSON: %w", err)
	}

	var port int
	switch v := vj.Port.(type) {
	case float64:
		port = int(v)
	case string:
		port, _ = strconv.Atoi(v)
	}

	tls := false
	if vj.TLS == "tls" {
		tls = true
	}

	network := strings.ToLower(strings.TrimSpace(vj.Net))
	if network == "" {
		network = "tcp"
	}

	name := vj.PS
	if name == "" {
		name = fmt.Sprintf("%s:%d", vj.Add, port)
	}

	node := ProxyNode{
		Name:         name,
		OriginalName: name,
		Type:         "vmess",
		Server:       vj.Add,
		Port:         port,
		UUID:         vj.ID,
		AlterID:      vj.AID,
		Network:      network,
		TLS:          tls,
		Servername:   strings.TrimSpace(vj.SNI),
		UDP:          vj.UDP,
		RawLine:      rawLine,
		RawJSON:      strings.TrimSpace(string(decoded)),
	}
	switch network {
	case "ws":
		node.WSPath = strings.TrimSpace(vj.Path)
		node.WSHost = strings.TrimSpace(vj.Host)
	case "grpc":
		node.GRPCService = strings.TrimSpace(vj.Path)
		if node.GRPCService == "" {
			node.GRPCService = strings.TrimSpace(vj.Host)
		}
	}
	return node, nil
}

// parseVlessLink parses the VLESS URL form used by JustMySocks, including
// Reality transport parameters. The renderer maps these fields to the Mihomo
// Clash vless schema.
func parseVlessLink(link string) (ProxyNode, error) {
	rawLine := link
	parsed, err := url.Parse(link)
	if err != nil {
		return ProxyNode{}, fmt.Errorf("failed to parse vless link: %w", err)
	}
	if parsed.Scheme != "vless" {
		return ProxyNode{}, fmt.Errorf("invalid vless scheme")
	}
	if parsed.User == nil {
		return ProxyNode{}, fmt.Errorf("invalid vless format: missing uuid")
	}
	uuid := strings.TrimSpace(parsed.User.Username())
	if uuid == "" {
		return ProxyNode{}, fmt.Errorf("invalid vless format: missing uuid")
	}
	host := parsed.Hostname()
	portStr := parsed.Port()
	if host == "" || portStr == "" {
		return ProxyNode{}, fmt.Errorf("invalid vless format: missing server:port")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return ProxyNode{}, fmt.Errorf("invalid vless port: %w", err)
	}

	query := parsed.Query()
	encryption := strings.ToLower(strings.TrimSpace(query.Get("encryption")))
	if encryption != "" && encryption != "none" {
		return ProxyNode{}, fmt.Errorf("unsupported vless encryption %q", encryption)
	}
	network := strings.ToLower(strings.TrimSpace(query.Get("type")))
	if network == "" {
		network = "tcp"
	}
	switch network {
	case "tcp", "ws", "grpc":
	default:
		return ProxyNode{}, fmt.Errorf("unsupported vless transport %q", network)
	}
	security := strings.ToLower(strings.TrimSpace(query.Get("security")))
	switch security {
	case "", "none", "tls", "reality":
	default:
		return ProxyNode{}, fmt.Errorf("unsupported vless security %q", security)
	}
	servername := strings.TrimSpace(query.Get("sni"))
	if servername == "" {
		servername = strings.TrimSpace(query.Get("serverName"))
	}
	fingerprint := strings.TrimSpace(query.Get("fp"))
	publicKey := strings.TrimSpace(query.Get("pbk"))
	shortID := strings.TrimSpace(query.Get("sid"))
	flow := strings.TrimSpace(query.Get("flow"))
	wsPath := strings.TrimSpace(query.Get("path"))
	wsHost := strings.TrimSpace(query.Get("host"))
	grpcService := strings.TrimSpace(query.Get("serviceName"))
	if grpcService == "" {
		grpcService = strings.TrimSpace(query.Get("servicename"))
	}
	udp := parseBoolValue(query.Get("udp"))
	if security == "reality" && publicKey == "" {
		return ProxyNode{}, fmt.Errorf("vless reality link missing public key")
	}
	if flow != "" && security != "reality" && security != "tls" {
		return ProxyNode{}, fmt.Errorf("vless flow requires tls or reality")
	}

	name := strings.TrimSpace(parsed.Fragment)
	if name == "" {
		name = fmt.Sprintf("%s:%d", host, port)
	}

	raw := make(map[string]string, len(query)+1)
	for key, values := range query {
		if len(values) > 0 {
			raw[key] = values[0]
		}
	}
	raw["uuid"] = uuid
	rawJSON, _ := json.Marshal(raw)

	return ProxyNode{
		Name:         name,
		OriginalName: name,
		Type:         "vless",
		Server:       host,
		Port:         port,
		UUID:         uuid,
		Network:      network,
		TLS:          security == "tls" || security == "reality",
		UDP:          udp,
		WSPath:       wsPath,
		WSHost:       wsHost,
		GRPCService:  grpcService,
		Flow:         flow,
		Servername:   servername,
		Fingerprint:  fingerprint,
		PublicKey:    publicKey,
		ShortID:      shortID,
		Reality:      security == "reality",
		RawLine:      rawLine,
		RawJSON:      string(rawJSON),
	}, nil
}

func splitHostPort(hostPort string) (string, string, error) {
	if strings.HasPrefix(hostPort, "[") {
		closeBracket := strings.Index(hostPort, "]")
		if closeBracket == -1 {
			return "", "", fmt.Errorf("invalid host:port format")
		}
		host := hostPort[1:closeBracket]
		if len(hostPort) > closeBracket+1 && hostPort[closeBracket+1] == ':' {
			return host, hostPort[closeBracket+2:], nil
		}
		return "", "", fmt.Errorf("invalid host:port format")
	}

	idx := strings.LastIndex(hostPort, ":")
	if idx == -1 {
		return "", "", fmt.Errorf("invalid host:port format")
	}
	return hostPort[:idx], hostPort[idx+1:], nil
}
