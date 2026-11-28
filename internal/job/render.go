package job

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"jms2c/internal/adapter"
	_ "jms2c/internal/adapter/mihomo" // register the default adapter
	"jms2c/internal/config"
	"jms2c/internal/parser"
)

const (
	defaultRenderAdapter = "mihomo"
	rulesModeInline      = "inline"
	rulesModeProvider    = "provider"

	groupModeSimple  = "simple"
	groupModeACL4SSR = "acl4ssr"

	simpleSelectGroupName  = "🚀 节点选择"
	simpleAutoGroupName    = "♻️ 自动选择"
	simpleAutoTestURL      = "http://www.gstatic.com/generate_204"
	simpleAutoTestInterval = 300
)

// groupMode resolves renderer.group_mode. Empty keeps the default simple mode;
// validation rejects any other value at startup.
func groupMode(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case groupModeACL4SSR:
		return groupModeACL4SSR
	default:
		return groupModeSimple
	}
}

// rulesMode resolves renderer.rules_mode. Empty keeps the historical default;
// validation rejects any other value at startup.
func rulesMode(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case rulesModeProvider:
		return rulesModeProvider
	default:
		return rulesModeInline
	}
}

// rendererType maps legacy configuration values onto registered adapter names.
// Empty values keep the historical default and "clash" is the pre-R3 spelling
// of the mihomo adapter.
func rendererType(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "clash":
		return defaultRenderAdapter
	default:
		return strings.ToLower(strings.TrimSpace(value))
	}
}

// renderConfig converts parsed nodes and rules into adapter input and renders
// it with the configured adapter. Empty nodes fail before any publish step.
func renderConfig(ctx context.Context, j config.JobConfig, nodes []parser.ProxyNode, rules *parser.RuleConfig) ([]byte, error) {
	if len(nodes) == 0 {
		return nil, fmt.Errorf("no nodes parsed; refusing to publish an empty configuration")
	}
	name := rendererType(j.Renderer.Type)
	renderer, err := adapter.Get(name)
	if err != nil {
		return nil, fmt.Errorf("renderer %q: %w", name, err)
	}
	in, err := buildAdapterInput(j, nodes, rules)
	if err != nil {
		return nil, fmt.Errorf("build adapter input: %w", err)
	}
	data, err := renderer.Render(ctx, in)
	if err != nil {
		return nil, fmt.Errorf("render config: %w", err)
	}
	return data, nil
}

// buildAdapterInput fills the neutral model from parser results. In acl4ssr
// mode it fails when a rule target is not closed instead of retargeting the
// rule; simple mode maps every target onto the fixed two-group layout.
func buildAdapterInput(j config.JobConfig, nodes []parser.ProxyNode, rules *parser.RuleConfig) (adapter.Input, error) {
	in := adapter.Input{
		Nodes: make([]adapter.Node, 0, len(nodes)),
		Options: adapter.Options{
			MixedPort: j.Renderer.MixedPort,
			AllowLAN:  false,
			Mode:      "rule",
			LogLevel:  "info",
			DNS: adapter.DNSOptions{
				Enable:      true,
				Nameservers: []string{"223.5.5.5", "119.29.29.29"},
			},
		},
	}
	if in.Options.MixedPort == 0 {
		in.Options.MixedPort = 7890
	}
	for _, node := range nodes {
		in.Nodes = append(in.Nodes, adapterNode(node))
	}

	if groupMode(j.Renderer.GroupMode) == groupModeACL4SSR {
		in.ProxyGroups = materializeGroups(nodes, ruleGroups(rules))
		converted, err := convertRules(rules, in.ProxyGroups)
		if err != nil {
			return adapter.Input{}, err
		}
		in.Rules = converted
	} else {
		in.ProxyGroups = simpleProxyGroups(nodes)
		in.Rules = convertSimpleRules(rules)
	}
	// Inline mode expands remote rule sets into plain rules, so the artifact
	// must not carry rule-providers even when the entry lists rulesets.
	if rulesMode(j.Renderer.RulesMode) == rulesModeProvider {
		in.RuleProviders = convertRuleProviders(rules)
	}
	return in, nil
}

func ruleGroups(rules *parser.RuleConfig) []parser.ProxyGroup {
	if rules == nil {
		return nil
	}
	return rules.Groups
}

func adapterNode(node parser.ProxyNode) adapter.Node {
	out := adapter.Node{
		Name:              node.Name,
		Type:              strings.ToLower(strings.TrimSpace(node.Type)),
		Server:            node.Server,
		Port:              node.Port,
		Cipher:            node.Cipher,
		Password:          node.Password,
		UUID:              node.UUID,
		AlterID:           node.AlterID,
		Network:           node.Network,
		TLS:               node.TLS,
		SNI:               node.Servername,
		WSPath:            node.WSPath,
		WSHost:            node.WSHost,
		GRPCService:       node.GRPCService,
		Flow:              node.Flow,
		Reality:           node.Reality,
		RealityPublicKey:  node.PublicKey,
		RealityShortID:    node.ShortID,
		ClientFingerprint: node.Fingerprint,
		Plugin:            node.Plugin,
		UDP:               node.UDP,
	}
	if len(node.PluginOpts) > 0 {
		out.PluginOpts = make(map[string]string, len(node.PluginOpts))
		for key, value := range node.PluginOpts {
			out.PluginOpts[key] = value
		}
	}
	return out
}

// simpleProxyGroups builds the fixed two-group layout. Every group receives all
// input nodes in input order with duplicate names removed; the select group also
// offers the auto group and DIRECT.
func simpleProxyGroups(nodes []parser.ProxyNode) []adapter.ProxyGroup {
	names := simpleNodeNames(nodes)
	selectMembers := make([]string, 0, len(names)+2)
	selectMembers = append(selectMembers, names...)
	selectMembers = append(selectMembers, simpleAutoGroupName, "DIRECT")
	return []adapter.ProxyGroup{
		{
			Name:    simpleSelectGroupName,
			Type:    "select",
			Proxies: selectMembers,
		},
		{
			Name:     simpleAutoGroupName,
			Type:     "url-test",
			Proxies:  append([]string(nil), names...),
			URL:      simpleAutoTestURL,
			Interval: simpleAutoTestInterval,
		},
	}
}

func simpleNodeNames(nodes []parser.ProxyNode) []string {
	names := make([]string, 0, len(nodes))
	seen := make(map[string]bool, len(nodes))
	for _, node := range nodes {
		name := node.Name
		if strings.TrimSpace(name) == "" || seen[name] {
			continue
		}
		seen[name] = true
		names = append(names, name)
	}
	return names
}

// convertSimpleRules keeps every rule but remaps its target onto the two simple
// groups. Rule types, payloads and no-resolve flags are preserved; RULE-SET
// keeps the provider name in its payload.
func convertSimpleRules(rules *parser.RuleConfig) []adapter.Rule {
	if rules == nil {
		return nil
	}
	out := make([]adapter.Rule, 0, len(rules.Rules)+1)
	hasMatch := false
	for _, line := range rules.Rules {
		rule, ok := parseRuleLine(line)
		if !ok {
			continue
		}
		if rule.Type == "MATCH" {
			hasMatch = true
		}
		rule.Target = simpleRuleTarget(rule)
		out = append(out, rule)
	}
	// The adapter appends MATCH,DIRECT when no final rule exists. Simple mode
	// always ends on the select group so no rule points outside the layout.
	if !hasMatch {
		out = append(out, adapter.Rule{Type: "MATCH", Target: simpleSelectGroupName})
	}
	return out
}

// simpleRuleTarget applies the documented mapping order: ad targets first, then
// final matches, then direct targets, and everything else to the select group.
func simpleRuleTarget(rule adapter.Rule) string {
	target := strings.TrimSpace(rule.Target)
	if target == "REJECT" || simpleAdGroup(target) {
		return "REJECT"
	}
	if rule.Type == "MATCH" || strings.EqualFold(target, "FINAL") || strings.EqualFold(target, "MATCH") {
		return simpleSelectGroupName
	}
	if target == "DIRECT" || simpleDirectGroup(target) {
		return "DIRECT"
	}
	if strings.EqualFold(rule.Type, "GEOIP") && strings.EqualFold(strings.TrimSpace(rule.Payload), "CN") {
		return "DIRECT"
	}
	return simpleSelectGroupName
}

func simpleDirectGroup(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, keyword := range []string{"全球直连", "直连", "local", "china", "direct", "download", "unban"} {
		if strings.Contains(lower, keyword) {
			return true
		}
	}
	return false
}

func simpleAdGroup(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, keyword := range []string{
		"广告", "应用净化", "隐私防护",
		"adblock", "banad", "banprogramad", "advert", "adrule", "adserv", "adfilter",
	} {
		if strings.Contains(lower, keyword) {
			return true
		}
	}
	for _, word := range []string{"ad", "ads", "ban"} {
		if hasASCIIWord(lower, word) {
			return true
		}
	}
	return false
}

func hasASCIIWord(value, word string) bool {
	for start := 0; start+len(word) <= len(value); start++ {
		index := strings.Index(value[start:], word)
		if index < 0 {
			return false
		}
		index += start
		beforeOK := index == 0 || !isASCIIWordByte(value[index-1])
		after := index + len(word)
		afterOK := after == len(value) || !isASCIIWordByte(value[after])
		if beforeOK && afterOK {
			return true
		}
		start = index
	}
	return false
}

func isASCIIWordByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

// materializeGroups expands ACL4SSR group patterns into concrete member names.
// The adapter only accepts closed references, so aliases, original names and
// regex patterns are resolved here.
func materializeGroups(nodes []parser.ProxyNode, groups []parser.ProxyGroup) []adapter.ProxyGroup {
	nodeNames := make(map[string]bool, len(nodes))
	for _, node := range nodes {
		nodeNames[node.Name] = true
	}
	groupNames := make(map[string]bool, len(groups))
	for _, group := range groups {
		groupNames[group.Name] = true
	}

	out := make([]adapter.ProxyGroup, 0, len(groups))
	for _, group := range groups {
		members := make([]string, 0, len(nodes))
		seen := make(map[string]bool, len(nodes))
		add := func(name string) {
			if name == "" || seen[name] {
				return
			}
			seen[name] = true
			members = append(members, name)
		}
		addAllNodes := func() {
			for _, node := range nodes {
				add(node.Name)
			}
		}

		for _, rawItem := range group.Items {
			item := strings.TrimSpace(rawItem)
			switch {
			case item == "":
				continue
			case item == "MATCH_ALL" || item == ".*":
				addAllNodes()
			case item == "DIRECT" || item == "REJECT" || item == "PASS":
				add(item)
			case groupNames[item]:
				add(item)
			case nodeNames[item]:
				add(item)
			default:
				if matched := matchNodesByName(nodes, item); len(matched) > 0 {
					for _, name := range matched {
						add(name)
					}
					continue
				}
				if re, err := regexp.Compile(item); err == nil {
					matchedAny := false
					for _, node := range nodes {
						if nodeMatchesRegexp(re, node) {
							add(node.Name)
							matchedAny = true
						}
					}
					if matchedAny {
						continue
					}
				}
				// Unknown literals keep the historical fallback: include every
				// node so the rendered config never points at a missing group.
				addAllNodes()
			}
		}

		out = append(out, adapter.ProxyGroup{
			Name:      group.Name,
			Type:      group.Type,
			Proxies:   members,
			URL:       group.URL,
			Interval:  group.Interval,
			Tolerance: group.Tolerance,
			Strategy:  group.Strategy,
		})
	}
	return out
}

func matchNodesByName(nodes []parser.ProxyNode, name string) []string {
	var matched []string
	for _, node := range nodes {
		if node.Name == name || node.OriginalName == name {
			matched = append(matched, node.Name)
			continue
		}
		for _, alias := range node.Aliases {
			if alias == name {
				matched = append(matched, node.Name)
				break
			}
		}
	}
	return matched
}

func nodeMatchesRegexp(re *regexp.Regexp, node parser.ProxyNode) bool {
	if re.MatchString(node.Name) {
		return true
	}
	if node.OriginalName != "" && re.MatchString(node.OriginalName) {
		return true
	}
	for _, alias := range node.Aliases {
		if alias != "" && re.MatchString(alias) {
			return true
		}
	}
	return false
}

// convertRules parses the legacy rule strings into the neutral model. Targets
// are never rewritten: a target must be a defined group, DIRECT, REJECT or
// PASS, otherwise rendering fails. ACL4SSR writes its final rule as
// "ruleset=FINAL,[]FINAL", which becomes "MATCH,FINAL" when the entry defines no
// group named FINAL; that ACL4SSR final marker is dropped so the adapter appends
// MATCH,DIRECT. No other rule may fall back to a different target.
func convertRules(rules *parser.RuleConfig, groups []adapter.ProxyGroup) ([]adapter.Rule, error) {
	if rules == nil {
		return nil, nil
	}
	targets := make(map[string]bool, len(groups)+3)
	for _, group := range groups {
		targets[group.Name] = true
	}
	targets["DIRECT"] = true
	targets["REJECT"] = true
	targets["PASS"] = true

	out := make([]adapter.Rule, 0, len(rules.Rules))
	for _, line := range rules.Rules {
		rule, ok := parseRuleLine(line)
		if !ok {
			continue
		}
		if !targets[rule.Target] {
			if rule.Type == "MATCH" && strings.EqualFold(rule.Target, "FINAL") {
				continue
			}
			return nil, fmt.Errorf("rule target %q is not defined", rule.Target)
		}
		out = append(out, rule)
	}
	return out, nil
}

func parseRuleLine(line string) (adapter.Rule, bool) {
	parts := strings.Split(line, ",")
	if len(parts) < 2 {
		return adapter.Rule{}, false
	}
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	ruleType := strings.ToUpper(parts[0])
	if ruleType == "FINAL" {
		ruleType = "MATCH"
	}
	if ruleType == "MATCH" {
		if parts[1] == "" {
			return adapter.Rule{}, false
		}
		return adapter.Rule{Type: "MATCH", Target: parts[1]}, true
	}
	if (ruleType == "DIRECT" || ruleType == "REJECT" || ruleType == "PASS") && len(parts) == 2 {
		return adapter.Rule{Type: "MATCH", Target: ruleType}, true
	}

	noResolve := false
	if len(parts) > 1 && strings.EqualFold(parts[len(parts)-1], "no-resolve") {
		noResolve = true
		parts = parts[:len(parts)-1]
	}
	if len(parts) < 3 {
		return adapter.Rule{}, false
	}
	target := parts[len(parts)-1]
	payload := strings.Join(parts[1:len(parts)-1], ",")
	if target == "" || payload == "" {
		return adapter.Rule{}, false
	}
	return adapter.Rule{
		Type:      ruleType,
		Payload:   payload,
		Target:    target,
		NoResolve: noResolve,
	}, true
}

func convertRuleProviders(rules *parser.RuleConfig) []adapter.RuleProvider {
	if rules == nil {
		return nil
	}
	providers := rules.RuleProviders
	if len(providers) == 0 && len(rules.Rulesets) > 0 {
		used := make(map[string]bool, len(rules.Rulesets))
		for _, ruleset := range rules.Rulesets {
			if strings.HasPrefix(ruleset.URL, "[]") {
				continue
			}
			name := uniqueJobProviderName(ruleset.Group, used)
			providers = append(providers, parser.RuleProvider{
				Name:     name,
				Type:     "http",
				Behavior: "classical",
				URL:      ruleset.URL,
				Interval: 86400,
			})
		}
	}
	out := make([]adapter.RuleProvider, 0, len(providers))
	for _, provider := range providers {
		item := adapter.RuleProvider{
			Name:     strings.TrimSpace(provider.Name),
			Type:     strings.TrimSpace(provider.Type),
			Behavior: strings.TrimSpace(provider.Behavior),
			URL:      strings.TrimSpace(provider.URL),
			Path:     strings.TrimSpace(provider.Path),
			Interval: provider.Interval,
		}
		if item.Type == "" {
			item.Type = "http"
		}
		if item.Behavior == "" {
			item.Behavior = "classical"
		}
		if item.Interval <= 0 {
			item.Interval = 86400
		}
		out = append(out, item)
	}
	return out
}

func uniqueJobProviderName(base string, used map[string]bool) string {
	base = strings.TrimSpace(base)
	if base == "" {
		base = "ruleset"
	}
	name := base
	for i := 2; used[name]; i++ {
		name = fmt.Sprintf("%s-%d", base, i)
	}
	used[name] = true
	return name
}
