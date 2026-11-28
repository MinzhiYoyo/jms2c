package parser

import (
	"context"
	"crypto/md5"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"jms2c/internal/cache"
)

type ProxyGroup struct {
	Name      string
	Type      string
	Items     []string
	URL       string
	Interval  int
	Tolerance int
	Strategy  string
}

type Ruleset struct {
	Group string
	URL   string
}

// RuleProvider is one rule-provider parsed from an ACL4SSR entry. It mirrors
// adapter.RuleProvider without making the parser depend on the adapter package.
type RuleProvider struct {
	Name     string
	Type     string
	Behavior string
	URL      string
	Path     string
	Interval int
}

type RuleConfig struct {
	Groups   []ProxyGroup
	Rulesets []Ruleset
	Rules    []string
	// RuleProviders carries the non-inline rulesets for adapter rule-providers.
	// The legacy Rules field remains for callers that still expand rulesets.
	RuleProviders []RuleProvider
}

func FetchRules(entryURL string, rulesDir string, cacheDir string, cacheTTL int, memCache *cache.Cache) (*RuleConfig, error) {
	return FetchRulesWith(context.Background(), http.DefaultClient, entryURL, rulesDir, cacheDir, cacheTTL, memCache, 0)
}

func FetchRulesWith(ctx context.Context, client *http.Client, entryURL string, rulesDir string, cacheDir string, cacheTTL int, memCache *cache.Cache, maxBytes int64) (*RuleConfig, error) {
	if client == nil {
		client = http.DefaultClient
	}
	iniContent, err := downloadWithCacheCtx(ctx, client, entryURL, rulesDir, cacheTTL, memCache, maxBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch rules entry: %w", err)
	}

	rc := &RuleConfig{}
	lines := strings.Split(string(iniContent), "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}

		if strings.HasPrefix(line, "ruleset=") {
			ruleset := parseRuleset(strings.TrimPrefix(line, "ruleset="))
			if ruleset != nil {
				rc.Rulesets = append(rc.Rulesets, *ruleset)
			}
		} else if strings.HasPrefix(line, "custom_proxy_group=") {
			group := parseProxyGroup(strings.TrimPrefix(line, "custom_proxy_group="))
			if group != nil {
				rc.Groups = append(rc.Groups, *group)
			}
		}
	}

	for _, rs := range rc.Rulesets {
		if strings.HasPrefix(rs.URL, "[]") {
			rc.Rules = append(rc.Rules, inlineRulesetRules(strings.TrimPrefix(rs.URL, "[]"), rs.Group)...)
			continue
		}
	}

	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, rs := range rc.Rulesets {
		if strings.HasPrefix(rs.URL, "[]") {
			continue
		}

		wg.Add(1)
		go func(rs Ruleset) {
			defer wg.Done()

			rulesContent, dlErr := downloadWithCacheCtx(ctx, client, rs.URL, cacheDir, cacheTTL, memCache, maxBytes)
			if dlErr != nil {
				fmt.Fprintln(os.Stderr, "warning: failed to download ruleset")
				return
			}

			rules := parseRulesetContent(string(rulesContent), rs.Group)

			mu.Lock()
			rc.Rules = append(rc.Rules, rules...)
			mu.Unlock()
		}(rs)
	}

	wg.Wait()

	sortRules(rc.Rules)
	rc.Rules = dedupeRules(rc.Rules)
	if err := validateInlineRuleLimits(rc.Rules); err != nil {
		return nil, err
	}

	return rc, nil
}

const (
	maxInlineRules     = 200000
	maxInlineRuleBytes = 10 << 20
)

// dedupeRules keeps the first occurrence of each rule in the sorted order.
// ACL4SSR rule sets commonly repeat the same rule across files.
func dedupeRules(rules []string) []string {
	if len(rules) == 0 {
		return rules
	}
	seen := make(map[string]struct{}, len(rules))
	out := rules[:0]
	for _, rule := range rules {
		if _, ok := seen[rule]; ok {
			continue
		}
		seen[rule] = struct{}{}
		out = append(out, rule)
	}
	return out
}

// validateInlineRuleLimits rejects oversized inline rule sets before they are
// rendered. The message carries only counts and limits, never URLs or tokens.
func validateInlineRuleLimits(rules []string) error {
	if len(rules) > maxInlineRules {
		return fmt.Errorf("inline rules exceed limit: %d rules (max %d)", len(rules), maxInlineRules)
	}
	total := 0
	for i, rule := range rules {
		if i > 0 {
			total++ // newline separator in the serialized rule list
		}
		total += len(rule)
		if total > maxInlineRuleBytes {
			return fmt.Errorf("inline rules exceed size limit: more than %d bytes", maxInlineRuleBytes)
		}
	}
	return nil
}

// FetchRulesNeutralWith parses an ACL4SSR entry without downloading or
// expanding rule-set files. Remote rulesets become rule-providers plus
// RULE-SET rules, which is the shape the output adapter consumes.
func FetchRulesNeutralWith(ctx context.Context, client *http.Client, entryURL string, rulesDir string, cacheDir string, cacheTTL int, memCache *cache.Cache, maxBytes int64) (*RuleConfig, error) {
	if client == nil {
		client = http.DefaultClient
	}
	iniContent, err := downloadWithCacheCtx(ctx, client, entryURL, rulesDir, cacheTTL, memCache, maxBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch rules entry: %w", err)
	}

	rc := &RuleConfig{}
	for _, line := range strings.Split(string(iniContent), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "ruleset="):
			if ruleset := parseRuleset(strings.TrimPrefix(line, "ruleset=")); ruleset != nil {
				rc.Rulesets = append(rc.Rulesets, *ruleset)
			}
		case strings.HasPrefix(line, "custom_proxy_group="):
			if group := parseProxyGroup(strings.TrimPrefix(line, "custom_proxy_group=")); group != nil {
				rc.Groups = append(rc.Groups, *group)
			}
		}
	}

	used := make(map[string]bool, len(rc.Rulesets))
	for _, rs := range rc.Rulesets {
		if strings.HasPrefix(rs.URL, "[]") {
			rc.Rules = append(rc.Rules, inlineRulesetRules(strings.TrimPrefix(rs.URL, "[]"), rs.Group)...)
			continue
		}
		name := uniqueProviderName(rs.Group, used)
		rc.RuleProviders = append(rc.RuleProviders, RuleProvider{
			Name:     name,
			Type:     "http",
			Behavior: "classical",
			URL:      rs.URL,
			Interval: defaultRuleProviderInterval,
		})
		rc.Rules = append(rc.Rules, fmt.Sprintf("RULE-SET,%s,%s", name, rs.Group))
	}
	return rc, nil
}

const defaultRuleProviderInterval = 86400

func uniqueProviderName(base string, used map[string]bool) string {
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

// inlineRulesetRules converts the content after "[]" in an ACL4SSR ruleset line
// into one or more rules. It never downloads anything.
func inlineRulesetRules(content, group string) []string {
	content = strings.TrimSpace(content)
	if content == "" {
		return nil
	}
	upper := strings.ToUpper(content)
	switch upper {
	case "FINAL":
		return []string{"MATCH," + group}
	case "DIRECT", "REJECT", "PASS":
		return []string{"MATCH," + upper}
	}

	parts := strings.Split(content, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	if len(parts) == 1 {
		// A bare value is a final-match target.
		return []string{"MATCH," + content}
	}
	ruleType := strings.ToUpper(parts[0])
	payloadParts := parts[1:]
	noResolve := false
	if len(payloadParts) > 0 && strings.EqualFold(payloadParts[len(payloadParts)-1], "no-resolve") {
		noResolve = true
		payloadParts = payloadParts[:len(payloadParts)-1]
	}
	payload := strings.Join(payloadParts, ",")
	if payload == "" {
		return nil
	}
	rule := fmt.Sprintf("%s,%s,%s", ruleType, payload, group)
	if noResolve {
		rule += ",no-resolve"
	}
	return []string{rule}
}

func sortRules(rules []string) {
	sort.Slice(rules, func(i, j int) bool {
		return getRulePriority(rules[i]) < getRulePriority(rules[j])
	})
}

func getRulePriority(rule string) int {
	parts := strings.SplitN(rule, ",", 2)
	if len(parts) < 2 {
		return 100
	}

	ruleType := strings.TrimSpace(parts[0])
	ruleArg := strings.TrimSpace(parts[1])

	if ruleType == "MATCH" || ruleType == "FINAL" {
		return 300
	}

	if ruleType == "GEOIP" && strings.HasPrefix(ruleArg, "CN,") {
		return 200
	}

	return 100
}

func parseRuleset(s string) *Ruleset {
	parts := strings.SplitN(s, ",", 2)
	if len(parts) != 2 {
		return nil
	}
	return &Ruleset{
		Group: strings.TrimSpace(parts[0]),
		URL:   strings.TrimSpace(parts[1]),
	}
}

func parseProxyGroup(s string) *ProxyGroup {
	parts := strings.Split(s, "`")
	if len(parts) < 2 {
		return nil
	}

	name := strings.TrimSpace(parts[0])
	groupType := strings.TrimSpace(parts[1])

	switch groupType {
	case "select":
		var items []string
		for _, item := range parts[2:] {
			item = strings.TrimSpace(item)
			if strings.HasPrefix(item, "[]") {
				item = strings.TrimPrefix(item, "[]")
			}
			if item != "" {
				items = append(items, item)
			}
		}
		return &ProxyGroup{
			Name:  name,
			Type:  "select",
			Items: items,
		}

	case "url-test", "fallback", "load-balance":
		url := ""
		interval := 300
		tolerance := 50
		strategy := ""

		if len(parts) > 3 {
			url = strings.TrimSpace(parts[3])
		}
		if len(parts) > 4 {
			fmt.Sscanf(strings.TrimSpace(parts[4]), "%d", &interval)
		}
		if len(parts) > 5 {
			fmt.Sscanf(strings.TrimSpace(parts[5]), "%d", &tolerance)
		}
		if len(parts) > 6 && groupType == "load-balance" {
			strategy = strings.TrimSpace(parts[6])
		}

		var items []string
		for _, item := range parts[2:3] {
			item = strings.TrimSpace(item)
			if item == ".*" {
				items = []string{"MATCH_ALL"}
			} else {
				items = append(items, item)
			}
		}

		return &ProxyGroup{
			Name:      name,
			Type:      groupType,
			Items:     items,
			URL:       url,
			Interval:  interval,
			Tolerance: tolerance,
			Strategy:  strategy,
		}

	default:
		return nil
	}
}

var supportedRuleTypes = map[string]bool{
	"DOMAIN-SUFFIX":  true,
	"DOMAIN":         true,
	"DOMAIN-KEYWORD": true,
	"IP-CIDR":        true,
	"SRC-IP-CIDR":    true,
	"GEOIP":          true,
	"PROCESS-NAME":   true,
	"DST-PORT":       true,
	"SRC-PORT":       true,
	"MATCH":          true,
}

func parseRulesetContent(content, groupName string) []string {
	var rules []string
	lines := strings.Split(content, "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}

		parts := strings.SplitN(line, ",", 2)
		if len(parts) < 2 {
			continue
		}

		ruleType := strings.TrimSpace(parts[0])
		if !supportedRuleTypes[ruleType] {
			continue
		}

		if strings.HasSuffix(line, ",no-resolve") {
			line = strings.TrimSuffix(line, ",no-resolve")
			rules = append(rules, fmt.Sprintf("%s,%s,no-resolve", line, groupName))
		} else {
			rules = append(rules, fmt.Sprintf("%s,%s", line, groupName))
		}
	}

	return rules
}

func downloadWithCache(url string, cacheDir string, cacheTTL int, memCache *cache.Cache) ([]byte, error) {
	return downloadWithCacheCtx(context.Background(), http.DefaultClient, url, cacheDir, cacheTTL, memCache, 0)
}

func downloadWithCacheCtx(ctx context.Context, client *http.Client, url string, cacheDir string, cacheTTL int, memCache *cache.Cache, maxBytes int64) ([]byte, error) {
	cacheKey := fmt.Sprintf("rules_%x", md5.Sum([]byte(url)))

	if memCache != nil {
		if data, ok := memCache.Get(cacheKey, cacheTTL); ok {
			return data, nil
		}
	}

	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return nil, fmt.Errorf("create rules cache: %w", err)
	}

	fileName := urlToFileName(url)
	filePath := filepath.Join(cacheDir, fileName)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		if data, readErr := os.ReadFile(filePath); readErr == nil {
			if memCache != nil {
				memCache.Set(cacheKey, data)
			}
			return data, nil
		}
		return nil, fmt.Errorf("download failed and no cache available: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		if data, readErr := os.ReadFile(filePath); readErr == nil {
			if memCache != nil {
				memCache.Set(cacheKey, data)
			}
			return data, nil
		}
		return nil, fmt.Errorf("download failed and no cache available: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		if data, readErr := os.ReadFile(filePath); readErr == nil {
			if memCache != nil {
				memCache.Set(cacheKey, data)
			}
			return data, nil
		}
		return nil, fmt.Errorf("unexpected status %d and no cache available", resp.StatusCode)
	}

	var data []byte
	if maxBytes > 0 {
		data, err = io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		if err == nil && int64(len(data)) > maxBytes {
			return nil, fmt.Errorf("response exceeds %d bytes", maxBytes)
		}
	} else {
		data, err = io.ReadAll(resp.Body)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	if err := os.WriteFile(filePath, data, 0o600); err != nil {
		return nil, fmt.Errorf("write rules cache: %w", err)
	}
	if memCache != nil {
		memCache.Set(cacheKey, data)
	}

	return data, nil
}

var rulesCacheUnsafeChars = regexp.MustCompile(`[^a-zA-Z0-9._-]`)

// urlToFileName builds a readable cache name that cannot collide when two long
// URLs share a prefix: a 12-hex-digit MD5 prefix plus at most 120 safe chars.
func urlToFileName(url string) string {
	sum := md5.Sum([]byte(url))
	safe := rulesCacheUnsafeChars.ReplaceAllString(url, "_")
	if len(safe) > 120 {
		safe = safe[:120]
	}
	return fmt.Sprintf("%x-%s", sum[:6], safe)
}
