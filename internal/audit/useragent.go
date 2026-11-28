package audit

import "strings"

// UserAgentInfo is the heuristic result of parsing a User-Agent string.
// Unrecognized values are left empty; DeviceType always has a value and falls
// back to "unknown".
type UserAgentInfo struct {
	DeviceType     string
	OSName         string
	OSVersion      string
	ClientName     string
	ClientVersion  string
	BrowserName    string
	BrowserVersion string
}

type userAgentClient struct {
	name   string
	tokens []string
}

// Order matters: more specific clients must be checked before generic "Clash".
var userAgentClients = []userAgentClient{
	{name: "v2rayNG", tokens: []string{"v2rayng"}},
	{name: "v2rayN", tokens: []string{"v2rayn"}},
	{name: "Clash Verge", tokens: []string{"clash-verge", "clashverge", "clash verge"}},
	{name: "Clash for Windows", tokens: []string{"clashforwindows", "clash for windows"}},
	{name: "ClashX", tokens: []string{"clashx"}},
	{name: "Mihomo", tokens: []string{"mihomo", "clash.meta", "clash meta"}},
	{name: "Clash", tokens: []string{"clash"}},
	{name: "sing-box", tokens: []string{"sing-box", "singbox"}},
	{name: "Shadowrocket", tokens: []string{"shadowrocket"}},
	{name: "Quantumult X", tokens: []string{"quantumult x", "quantumult%20x"}},
	{name: "Surge", tokens: []string{"surge"}},
	{name: "NekoBox", tokens: []string{"nekobox"}},
	{name: "Hiddify", tokens: []string{"hiddify"}},
}

var botTokens = []string{
	"bot/",
	"crawler",
	"spider",
	"slurp",
	"facebookexternalhit",
	"curl/",
	"wget/",
	"python-requests",
	"go-http-client",
	"libwww-perl",
	"headlesschrome",
}

// ParseUserAgent recognizes common proxy clients, browsers and operating
// systems with plain string matching. It never panics and always returns a
// DeviceType, using "unknown" when nothing matches.
func ParseUserAgent(ua string) UserAgentInfo {
	info := UserAgentInfo{DeviceType: "unknown"}
	if strings.TrimSpace(ua) == "" {
		return info
	}
	s := strings.ToLower(ua)

	info.ClientName, info.ClientVersion = detectClient(s)
	info.BrowserName, info.BrowserVersion = detectBrowser(s)
	info.OSName, info.OSVersion = detectOS(s)
	info.DeviceType = detectDevice(s)

	if info.DeviceType == "unknown" {
		info.DeviceType = clientDeviceFallback(info.ClientName)
	}
	// Android proxy clients rarely send the "Mobile" token, but they run on
	// phones; only keep "tablet" when a browser says otherwise.
	if info.DeviceType == "tablet" && info.OSName == "Android" &&
		info.ClientName != "" && info.BrowserName == "" {
		info.DeviceType = "mobile"
	}
	return info
}

func detectClient(s string) (string, string) {
	for _, client := range userAgentClients {
		for _, token := range client.tokens {
			if strings.Contains(s, token) {
				return client.name, versionAfter(s, token)
			}
		}
	}
	return "", ""
}

func detectBrowser(s string) (string, string) {
	switch {
	case strings.Contains(s, "edgios/"):
		return "Edge", versionAfter(s, "edgios/")
	case strings.Contains(s, "edga/"):
		return "Edge", versionAfter(s, "edga/")
	case strings.Contains(s, "edg/"):
		return "Edge", versionAfter(s, "edg/")
	case strings.Contains(s, "crios/"):
		return "Chrome", versionAfter(s, "crios/")
	case strings.Contains(s, "chrome/"):
		return "Chrome", versionAfter(s, "chrome/")
	case strings.Contains(s, "chromium/"):
		return "Chrome", versionAfter(s, "chromium/")
	case strings.Contains(s, "fxios/"):
		return "Firefox", versionAfter(s, "fxios/")
	case strings.Contains(s, "firefox/"):
		return "Firefox", versionAfter(s, "firefox/")
	case strings.Contains(s, "safari/"):
		// Safari's real version is in Version/x.y; Safari/ is the engine build.
		return "Safari", versionAfter(s, "version/")
	}
	return "", ""
}

func detectOS(s string) (string, string) {
	switch {
	case strings.Contains(s, "windows phone"):
		return "Windows Phone", versionAfter(s, "windows phone os ")
	case strings.Contains(s, "iphone os "):
		return "iOS", versionAfter(s, "iphone os ")
	case strings.Contains(s, "ipad"):
		return "iOS", versionAfter(s, "cpu os ")
	case strings.Contains(s, "android"):
		return "Android", versionAfter(s, "android ")
	case strings.Contains(s, "windows nt "):
		return "Windows", normalizeWindowsVersion(versionAfter(s, "windows nt "))
	case strings.Contains(s, "windows"):
		return "Windows", ""
	case strings.Contains(s, "mac os x"), strings.Contains(s, "macintosh"):
		return "macOS", versionAfter(s, "mac os x ")
	case strings.Contains(s, "linux"), strings.Contains(s, "x11"):
		return "Linux", ""
	}
	return "", ""
}

func detectDevice(s string) string {
	switch {
	case detectBot(s):
		return "bot"
	case strings.Contains(s, "ipad"), strings.Contains(s, "tablet"),
		strings.Contains(s, "kindle"), strings.Contains(s, "silk/"):
		return "tablet"
	case strings.Contains(s, "android") && !strings.Contains(s, "mobile"):
		return "tablet"
	case containsAny(s, "iphone", "ipod", "windows phone", "mobile", "blackberry"):
		return "mobile"
	case containsAny(s, "windows", "macintosh", "mac os x", "x11", "linux"):
		return "desktop"
	}
	return "unknown"
}

func detectBot(s string) bool {
	for _, token := range botTokens {
		if strings.Contains(s, token) {
			return true
		}
	}
	return false
}

func clientDeviceFallback(client string) string {
	switch client {
	case "Shadowrocket", "Quantumult X", "v2rayNG", "NekoBox":
		return "mobile"
	case "Clash for Windows", "Clash Verge", "ClashX", "v2rayN":
		return "desktop"
	}
	return "unknown"
}

// versionAfter returns the numeric version following token, skipping common
// separators ("/", space, "v", "-", "_", ":", "(", "."). It returns "" when no
// digits follow. Underscores are normalized to dots for OS versions.
func versionAfter(s, token string) string {
	idx := strings.Index(s, token)
	if idx < 0 {
		return ""
	}
	rest := strings.TrimLeft(s[idx+len(token):], " /v-_:(.")
	end := 0
	for end < len(rest) {
		c := rest[end]
		if (c >= '0' && c <= '9') || c == '.' || c == '_' {
			end++
			continue
		}
		break
	}
	v := strings.Trim(rest[:end], "._")
	return strings.ReplaceAll(v, "_", ".")
}

// Windows 11 reports the same "Windows NT 10.0" token as Windows 10, so the
// version stays "10" rather than guessing. Older NT versions are mapped to
// their marketing names.
func normalizeWindowsVersion(v string) string {
	switch v {
	case "10.0":
		return "10"
	case "6.3":
		return "8.1"
	case "6.2":
		return "8"
	case "6.1":
		return "7"
	case "6.0":
		return "Vista"
	case "5.1":
		return "XP"
	}
	return v
}

func containsAny(s string, tokens ...string) bool {
	for _, token := range tokens {
		if strings.Contains(s, token) {
			return true
		}
	}
	return false
}
