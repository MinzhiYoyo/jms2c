package converter

import (
	"fmt"
	"regexp"
	"strings"

	"jms2c/internal/parser"
)

// GenerateClash is the pre-R3 renderer kept for compatibility. Job rendering
// now goes through internal/adapter; new code should use the adapter registry.
func GenerateClash(nodes []parser.ProxyNode, rules *parser.RuleConfig, clashPort int) string {
	var b strings.Builder

	b.WriteString(fmt.Sprintf("mixed-port: %d\n", clashPort))
	b.WriteString("allow-lan: false\n")
	b.WriteString("mode: rule\n")
	b.WriteString("log-level: info\n")
	b.WriteString("\n")
	b.WriteString("dns:\n")
	b.WriteString("  enable: true\n")
	b.WriteString("  enhanced-mode: fake-ip\n")
	b.WriteString("  nameserver:\n")
	b.WriteString("    - 1.1.1.1\n")
	b.WriteString("    - 8.8.8.8\n")
	b.WriteString("\n")

	b.WriteString("proxies:\n")
	for _, node := range nodes {
		writeProxy(&b, node)
	}
	b.WriteString("\n")

	b.WriteString("proxy-groups:\n")
	for _, group := range rules.Groups {
		writeProxyGroup(&b, group, nodes)
	}
	b.WriteString("\n")

	b.WriteString("rules:\n")
	for _, rule := range rules.Rules {
		b.WriteString(fmt.Sprintf("  - %s\n", rule))
	}

	return b.String()
}

func writeProxy(b *strings.Builder, node parser.ProxyNode) {
	switch node.Type {
	case "ss":
		b.WriteString(fmt.Sprintf("  - name: %q\n", node.Name))
		b.WriteString("    type: ss\n")
		b.WriteString(fmt.Sprintf("    server: %s\n", node.Server))
		b.WriteString(fmt.Sprintf("    port: %d\n", node.Port))
		b.WriteString(fmt.Sprintf("    cipher: %s\n", node.Cipher))
		b.WriteString(fmt.Sprintf("    password: %s\n", node.Password))
		b.WriteString("\n")

	case "vmess":
		b.WriteString(fmt.Sprintf("  - name: %q\n", node.Name))
		b.WriteString("    type: vmess\n")
		b.WriteString(fmt.Sprintf("    server: %s\n", node.Server))
		b.WriteString(fmt.Sprintf("    port: %d\n", node.Port))
		b.WriteString(fmt.Sprintf("    uuid: %s\n", node.UUID))
		b.WriteString(fmt.Sprintf("    alterId: %d\n", node.AlterID))
		b.WriteString(fmt.Sprintf("    cipher: auto\n"))
		if node.TLS {
			b.WriteString("    tls: true\n")
		}
		if node.Network != "" && node.Network != "tcp" {
			b.WriteString(fmt.Sprintf("    network: %s\n", node.Network))
		}
		b.WriteString("\n")

	case "vless":
		b.WriteString(fmt.Sprintf("  - name: %q\n", node.Name))
		b.WriteString("    type: vless\n")
		b.WriteString(fmt.Sprintf("    server: %s\n", node.Server))
		b.WriteString(fmt.Sprintf("    port: %d\n", node.Port))
		b.WriteString(fmt.Sprintf("    uuid: %q\n", node.UUID))
		if node.Network != "" {
			b.WriteString(fmt.Sprintf("    network: %s\n", node.Network))
		}
		if node.TLS {
			b.WriteString("    tls: true\n")
		}
		b.WriteString("    udp: true\n")
		if node.Flow != "" {
			b.WriteString(fmt.Sprintf("    flow: %s\n", node.Flow))
		}
		if node.Servername != "" {
			b.WriteString(fmt.Sprintf("    servername: %q\n", node.Servername))
		}
		if node.Fingerprint != "" {
			b.WriteString(fmt.Sprintf("    client-fingerprint: %s\n", node.Fingerprint))
		}
		if node.Reality && node.PublicKey != "" {
			b.WriteString("    reality-opts:\n")
			b.WriteString(fmt.Sprintf("      public-key: %q\n", node.PublicKey))
			if node.ShortID != "" {
				b.WriteString(fmt.Sprintf("      short-id: %q\n", node.ShortID))
			}
		}
		b.WriteString("\n")
	}
}

func writeProxyGroup(b *strings.Builder, group parser.ProxyGroup, nodes []parser.ProxyNode) {
	b.WriteString(fmt.Sprintf("  - name: %q\n", group.Name))
	b.WriteString(fmt.Sprintf("    type: %s\n", group.Type))
	b.WriteString("    proxies:\n")

	switch group.Type {
	case "select":
		for _, item := range group.Items {
			if isGroupName(item, nodes) {
				b.WriteString(fmt.Sprintf("      - %s\n", item))
			} else {
				matched := matchNodesByPattern(item, nodes)
				for _, m := range matched {
					b.WriteString(fmt.Sprintf("      - %s\n", m))
				}
			}
		}

	case "url-test", "fallback", "load-balance":
		if len(group.Items) > 0 && group.Items[0] == "MATCH_ALL" {
			for _, node := range nodes {
				b.WriteString(fmt.Sprintf("      - %s\n", node.Name))
			}
		} else {
			for _, item := range group.Items {
				matched := matchNodesByPattern(item, nodes)
				for _, m := range matched {
					b.WriteString(fmt.Sprintf("      - %s\n", m))
				}
			}
		}
		if group.Type == "load-balance" {
			strategy := group.Strategy
			if strategy == "" {
				strategy = "consistent-hashing"
			}
			b.WriteString(fmt.Sprintf("    strategy: %s\n", strategy))
		}
		b.WriteString(fmt.Sprintf("    url: http://www.gstatic.com/generate_204\n"))
		b.WriteString(fmt.Sprintf("    interval: %d\n", group.Interval))
	}
}

func isGroupName(item string, nodes []parser.ProxyNode) bool {
	if item == "DIRECT" || item == "REJECT" {
		return true
	}
	if item == "MATCH_ALL" {
		return false
	}
	if isRegexPattern(item) {
		return false
	}
	for _, node := range nodes {
		if nodeMatchesName(node, item) {
			return false
		}
	}
	return true
}

// nodeMatchesName reports an exact match against the current name, the
// original subscription name or any alias (country code, country name).
func nodeMatchesName(node parser.ProxyNode, item string) bool {
	if item == "" {
		return false
	}
	if node.Name == item || node.OriginalName == item {
		return true
	}
	for _, alias := range node.Aliases {
		if alias == item {
			return true
		}
	}
	return false
}

func nodeMatchesPattern(re *regexp.Regexp, node parser.ProxyNode) bool {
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

func isRegexPattern(s string) bool {
	specialChars := ".*+?^${}()|[]\\"
	for _, c := range s {
		for _, sc := range specialChars {
			if c == sc {
				return true
			}
		}
	}
	return false
}

func matchNodesByPattern(pattern string, nodes []parser.ProxyNode) []string {
	if pattern == ".*" || pattern == "" {
		var names []string
		for _, node := range nodes {
			names = append(names, node.Name)
		}
		return names
	}

	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil
	}

	var matched []string
	for _, node := range nodes {
		if nodeMatchesPattern(re, node) {
			matched = append(matched, node.Name)
		}
	}

	if len(matched) == 0 {
		var names []string
		for _, node := range nodes {
			names = append(names, node.Name)
		}
		return names
	}

	return matched
}
