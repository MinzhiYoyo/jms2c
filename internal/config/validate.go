package config

import (
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/robfig/cron/v3"

	"jms2c/internal/geo"
)

// ValidationError reports every configuration problem found at startup.
type ValidationError struct {
	Problems []string
}

func (e *ValidationError) Error() string {
	if len(e.Problems) == 0 {
		return "配置无效"
	}
	return "配置无效：\n- " + strings.Join(e.Problems, "\n- ")
}

var slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// embeddedGeoDatabase reports whether this build carries the built-in MMDB.
// It is a variable so tests can cover the no-database branch.
var embeddedGeoDatabase = geo.HasEmbeddedDB

func (c *Config) Validate() error {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	// admin.email 只在非空时校验；serve 启动前会强制要求配置（旧测试配置无需补字段）。
	if email := strings.TrimSpace(c.Admin.Email); email != "" {
		if len(email) > 254 {
			add("admin.email: 不能超过 254 字符")
		} else if addr, err := mail.ParseAddress(email); err != nil || !strings.EqualFold(addr.Address, email) {
			add("admin.email: 必须是合法邮箱")
		}
	}

	if c.Server.Listen == "" {
		add("server.listen: 必填")
	} else if host, port, err := net.SplitHostPort(c.Server.Listen); err != nil {
		add("server.listen: 必须是 host:port")
	} else if host == "" {
		add("server.listen: 主机不能为空")
	} else if !validPort(port) {
		add("server.listen: 端口必须在 1-65535")
	}

	if c.Server.PublicURL == "" {
		add("server.public_url: 必填")
	} else if strings.HasSuffix(c.Server.PublicURL, "/") {
		add("server.public_url: 不能以 / 结尾")
	} else if parsed, err := url.Parse(c.Server.PublicURL); err != nil || parsed.Host == "" {
		add("server.public_url: 必须是绝对 URL")
	} else if parsed.Scheme != "https" && !(c.Server.DevInsecureCookies && parsed.Scheme == "http") {
		add("server.public_url: 生产必须使用 https://（仅 dev_insecure_cookies=true 时允许 http://）")
	} else if parsed.RawQuery != "" || parsed.Fragment != "" {
		add("server.public_url: 不能包含查询串或片段")
	}

	for _, cidr := range c.Server.TrustedProxies {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			add("server.trusted_proxies: %q 不是合法 CIDR", cidr)
		}
	}
	if _, err := time.LoadLocation(c.Server.Timezone); err != nil {
		add("server.timezone: %q 不是合法 IANA 时区", c.Server.Timezone)
	}
	if !c.Server.CookieSecure && !c.Server.DevInsecureCookies {
		add("server.cookie_secure: 设为 false 时必须同时设置 dev_insecure_cookies=true")
	}
	for name, d := range map[string]Duration{
		"server.read_header_timeout": c.Server.ReadHeaderTimeout,
		"server.read_timeout":        c.Server.ReadTimeout,
		"server.write_timeout":       c.Server.WriteTimeout,
		"server.idle_timeout":        c.Server.IdleTimeout,
		"server.shutdown_timeout":    c.Server.ShutdownTimeout,
	} {
		if d.Duration() <= 0 {
			add("%s: 必须大于 0", name)
		}
	}
	if c.Server.MaxBodyBytes <= 0 {
		add("server.max_body_bytes: 必须大于 0")
	}

	if c.Data.Dir == "" {
		add("data.dir: 必填")
	}
	if c.Data.ArtifactKeep < 1 {
		add("data.artifact_keep: 最小 1")
	}

	if c.Security.SessionIdleMinutes <= 0 {
		add("security.session_idle_minutes: 必须大于 0")
	}
	if c.Security.Global.PerMinute < 1 || c.Security.Global.PerMinute > 10000 {
		add("security.global.per_minute: 必须在 1-10000")
	}
	if c.Security.SessionRememberDays <= 0 {
		add("security.session_remember_days: 必须大于 0")
	}
	if c.Security.SessionTouchSeconds < 0 {
		add("security.session_touch_seconds: 不能为负")
	}
	if c.Security.Argon2.MemoryKiB < 19456 {
		add("security.argon2.memory_kib: 不得低于 19456")
	}
	if c.Security.Argon2.Iterations < 2 {
		add("security.argon2.iterations: 不得低于 2")
	}
	if c.Security.Argon2.Parallelism < 1 {
		add("security.argon2.parallelism: 不得低于 1")
	}
	if c.Security.Login.PerMinute <= 0 {
		add("security.login.per_minute: 必须大于 0")
	}
	if c.Security.Login.LockAfter <= 0 {
		add("security.login.lock_after: 必须大于 0")
	}
	if c.Security.Login.LockMinutes <= 0 {
		add("security.login.lock_minutes: 必须大于 0")
	}
	if c.Security.Forgot.PerEmailPerHour <= 0 {
		add("security.forgot.per_email_per_hour: 必须大于 0")
	}
	if c.Security.Forgot.PerIPPerHour <= 0 {
		add("security.forgot.per_ip_per_hour: 必须大于 0")
	}
	if c.Security.Download.PerMinute <= 0 {
		add("security.download.per_minute: 必须大于 0")
	}
	if c.Security.InviteTTLHours <= 0 {
		add("security.invite_ttl_hours: 必须大于 0")
	}
	if c.Security.ResetTTLMinutes <= 0 {
		add("security.reset_ttl_minutes: 必须大于 0")
	}

	problems = append(problems, c.rateLimitProblems()...)

	problems = append(problems, c.linkProblems()...)
	problems = append(problems, c.impersonationProblems()...)
	problems = append(problems, c.totpProblems()...)
	problems = append(problems, c.oidcProblems()...)

	if !validPort(strconv.Itoa(c.SMTP.Port)) {
		add("smtp.port: 端口必须在 1-65535")
	}
	switch c.SMTP.TLS {
	case "starttls", "implicit", "none":
	default:
		add("smtp.tls: 必须是 starttls / implicit / none")
	}
	if c.SMTP.TLS == "none" && !c.SMTP.AllowInsecure {
		add("smtp.tls: tls=none 时必须设置 allow_insecure=true")
	}
	if c.SMTP.PasswordEnv != "" && c.SMTP.PasswordFile != "" {
		add("smtp: password_env 与 password_file 只能设置一个")
	}
	if c.SMTP.Host != "" {
		if c.SMTP.FromAddress == "" {
			add("smtp.from_address: host 非空时必填")
		} else if _, err := mail.ParseAddress(c.SMTP.FromAddress); err != nil {
			add("smtp.from_address: %q 不是合法邮箱", c.SMTP.FromAddress)
		}
	}
	if c.SMTP.Username != "" && c.SMTP.PasswordEnv == "" && c.SMTP.PasswordFile == "" {
		add("smtp: username 非空时必须配置 password_env 或 password_file")
	}
	if c.SMTP.Timeout.Duration() <= 0 {
		add("smtp.timeout: 必须大于 0")
	}

	if c.Mail.ProductName == "" {
		add("mail.product_name: 必填")
	}
	if c.Mail.PerUserPerHour <= 0 {
		add("mail.per_user_per_hour: 必须大于 0")
	}
	if c.Mail.OutboxRetentionDays < 0 {
		add("mail.outbox_retention_days: 不能为负")
	}
	if c.Mail.ExpiryReminderHour < 0 || c.Mail.ExpiryReminderHour > 23 {
		add("mail.expiry_reminder_hour: 必须在 0-23")
	}
	if c.Mail.ExpiryReminderDays < 1 || c.Mail.ExpiryReminderDays > 30 {
		add("mail.expiry_reminder_days: 必须在 1-30")
	}
	if c.Mail.ExpiryReminderRepeatDays < 1 {
		add("mail.expiry_reminder_repeat_days: 必须大于 0")
	}

	problems = append(problems, c.mailNotificationProblems()...)

	if c.Retention.DownloadDays < 0 {
		add("retention.download_days: 不能为负")
	}
	if c.Retention.AuditDays < 0 {
		add("retention.audit_days: 不能为负")
	}
	if c.Retention.RunDays < 0 {
		add("retention.run_days: 不能为负")
	}
	if c.Retention.GeoInactiveDays < 0 {
		add("retention.geo_inactive_days: 不能为负")
	}
	if c.Retention.DownloadUsageDays < 0 {
		add("retention.download_usage_days: 不能为负")
	}
	if c.Retention.EmailBounceDays < 0 {
		add("retention.email_bounce_days: 不能为负")
	}
	if c.Retention.RunLogMaxBytes <= 0 {
		add("retention.run_log_max_bytes: 必须大于 0")
	}

	problems = append(problems, c.storageProblems()...)
	problems = append(problems, c.metricsProblems()...)
	problems = append(problems, c.downloadProblems()...)
	problems = append(problems, c.auditProblems()...)
	problems = append(problems, c.geoProblems()...)

	switch c.Logging.Level {
	case "debug", "info", "warn", "error":
	default:
		add("logging.level: 必须是 debug / info / warn / error")
	}
	switch c.Logging.Format {
	case "json", "text":
	default:
		add("logging.format: 必须是 json / text")
	}
	if c.Logging.MaxSizeMiB <= 0 {
		add("logging.max_size_mib: 必须大于 0")
	}
	if c.Logging.MaxBackups < 0 {
		add("logging.max_backups: 不能为负")
	}

	if len(c.Jobs) == 0 {
		add("jobs: 至少需要一项任务")
	}
	names := map[string]bool{}
	slugs := map[string]bool{}
	for i, job := range c.Jobs {
		prefix := fmt.Sprintf("jobs[%d]", i)
		if job.Name == "" {
			add("%s.name: 必填", prefix)
		} else if names[job.Name] {
			add("%s.name: %q 重复", prefix, job.Name)
		} else {
			names[job.Name] = true
		}
		if job.Slug == "" {
			add("%s.slug: 必填", prefix)
		} else if !slugPattern.MatchString(job.Slug) {
			add("%s.slug: 必须匹配 [a-z0-9][a-z0-9-]{0,63}", prefix)
		} else if slugs[job.Slug] {
			add("%s.slug: %q 重复", prefix, job.Slug)
		} else {
			slugs[job.Slug] = true
		}
		if job.Filename == "" {
			add("%s.filename: 必填", prefix)
		} else if filepath.Base(job.Filename) != job.Filename || strings.ContainsAny(job.Filename, `/\`) {
			add("%s.filename: 只能是 basename，不能包含路径分隔符", prefix)
		}
		if job.ContentType == "" {
			add("%s.content_type: 必填", prefix)
		}
		if job.Timeout.Duration() < 10*time.Second || job.Timeout.Duration() > 30*time.Minute {
			add("%s.timeout: 必须在 10s-30m", prefix)
		}
		if job.Cron != "" {
			if _, err := cron.ParseStandard(job.Cron); err != nil {
				add("%s.cron: %v", prefix, err)
			}
		}
		if job.Source.Type != "justmysocks" {
			add("%s.source.type: 只支持 justmysocks", prefix)
		}
		if err := validateHTTPURL(job.Source.ServiceURL, true); err != nil {
			add("%s.source.service_url: %v", prefix, err)
		}
		if job.Source.TrafficURL != "" {
			if err := validateHTTPURL(job.Source.TrafficURL, false); err != nil {
				add("%s.source.traffic_url: %v", prefix, err)
			}
		}
		if job.Source.MaxResponseBytes <= 0 {
			add("%s.source.max_response_bytes: 必须大于 0", prefix)
		}
		if job.Source.MaxRedirects < 0 {
			add("%s.source.max_redirects: 不能为负", prefix)
		}
		switch job.Renderer.Type {
		case "mihomo", "clash":
		default:
			add("%s.renderer.type: 只支持 mihomo（兼容旧值 clash）", prefix)
		}
		if job.Renderer.MixedPort < 1 || job.Renderer.MixedPort > 65535 {
			add("%s.renderer.mixed_port: 必须在 1-65535", prefix)
		}
		switch job.Renderer.Mode {
		case "rule", "global", "direct":
		default:
			add("%s.renderer.mode: 必须是 rule / global / direct", prefix)
		}
		switch job.Renderer.LogLevel {
		case "silent", "error", "warning", "info", "debug":
		default:
			add("%s.renderer.log_level: 必须是 silent / error / warning / info / debug", prefix)
		}
		if err := validateHTTPURL(job.Renderer.RulesEntryURL, true); err != nil {
			add("%s.renderer.rules_entry_url: %v", prefix, err)
		}
		if job.Renderer.RulesCacheTTL.Duration() <= 0 {
			add("%s.renderer.rules_cache_ttl: 必须大于 0", prefix)
		}
		switch job.Renderer.RulesMode {
		case "", "inline", "provider":
		default:
			add("%s.renderer.rules_mode: 只支持 inline / provider", prefix)
		}
		switch job.Renderer.GroupMode {
		case "", "simple", "acl4ssr":
		default:
			add("%s.renderer.group_mode: 只支持 simple / acl4ssr", prefix)
		}
	}

	if len(problems) > 0 {
		return &ValidationError{Problems: problems}
	}
	return nil
}

// 所有值必须大于 0：敏感操作限速不提供关闭开关。
func (c *Config) rateLimitProblems() []string {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}
	rl := c.Security.RateLimit
	check := func(name string, value int) {
		if value <= 0 {
			add("security.rate_limit.%s: 必须大于 0", name)
		}
	}
	check("login.per_minute", rl.Login.PerMinute)
	check("login.lock_after", rl.Login.LockAfter)
	check("login.lock_minutes", rl.Login.LockMinutes)
	check("password_change.per_user_per_hour", rl.PasswordChange.PerUserPerHour)
	check("password_change.per_ip_per_hour", rl.PasswordChange.PerIPPerHour)
	check("admin_password_reset.per_admin_per_hour", rl.AdminPasswordReset.PerAdminPerHour)
	check("admin_password_reset.per_target_per_hour", rl.AdminPasswordReset.PerTargetPerHour)
	check("link_rotate.user_per_hour", rl.LinkRotate.UserPerHour)
	check("link_rotate.admin_per_hour", rl.LinkRotate.AdminPerHour)
	check("link_rotate.target_per_hour", rl.LinkRotate.TargetPerHour)
	check("download.per_token_per_minute", rl.Download.PerTokenPerMinute)
	check("invalid_token.per_ip_per_minute", rl.InvalidToken.PerIPPerMinute)
	check("user_create.per_admin_per_hour", rl.UserCreate.PerAdminPerHour)
	check("email_change.per_admin_per_hour", rl.EmailChange.PerAdminPerHour)
	check("account_toggle.per_admin_per_hour", rl.AccountToggle.PerAdminPerHour)
	check("mail_resend.per_admin_per_hour", rl.MailResend.PerAdminPerHour)
	check("mail_resend.per_recipient_per_hour", rl.MailResend.PerRecipientPerHour)
	check("job_run.per_admin_per_hour", rl.JobRun.PerAdminPerHour)
	check("schedule_change.per_admin_per_hour", rl.ScheduleChange.PerAdminPerHour)
	return problems
}

func (c *Config) auditProblems() []string {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	bs := c.Audit.BlobStore
	if bs.Enabled && !bs.AcknowledgeSensitive {
		add("audit.blob_store.enabled: 开启正文存储时必须同时设置 acknowledge_sensitive=true（blob 可能包含节点密码/UUID）")
	}
	if bs.MaxBlobBytes < 1024 || bs.MaxBlobBytes > 100*1024*1024 {
		add("audit.blob_store.max_blob_bytes: 必须在 1KB-100MB")
	}
	if bs.RequestBodyLimitBytes < 1024 || bs.RequestBodyLimitBytes > 1024*1024 {
		add("audit.blob_store.request_body_limit_bytes: 必须在 1KB-1MB")
	}
	if bs.GCGraceHours < 24 {
		add("audit.blob_store.gc_grace_hours: 不得小于 24")
	}
	if bs.GCBatchRows < 100 || bs.GCBatchRows > 5000 {
		add("audit.blob_store.gc_batch_rows: 必须在 100-5000")
	}
	return problems
}

var oidcProviderIDPattern = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

func (c *Config) linkProblems() []string {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	links := c.Security.Links
	if links.MaxPerUser < 1 || links.MaxPerUser > 50 {
		add("security.links.max_per_user: 必须在 1-50")
	}
	if links.NameMaxLen < 8 || links.NameMaxLen > 80 {
		add("security.links.name_max_len: 必须在 8-80")
	}
	if links.CreatePerHour < 1 || links.CreatePerHour > 100 {
		add("security.links.create_per_hour: 必须在 1-100")
	}
	if links.LastUsedTouchSeconds < 0 || links.LastUsedTouchSeconds > 86400 {
		add("security.links.last_used_touch_seconds: 必须在 0-86400")
	}
	return problems
}

func (c *Config) impersonationProblems() []string {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	imp := c.Security.Impersonation
	if imp.TTLMinutes < 5 || imp.TTLMinutes > 60 {
		add("security.impersonation.ttl_minutes: 必须在 5-60")
	}
	if imp.StartPerHour < 1 || imp.StartPerHour > 100 {
		add("security.impersonation.start_per_hour: 必须在 1-100")
	}
	return problems
}

func (c *Config) totpProblems() []string {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	totp := c.Security.TOTP
	issuer := strings.TrimSpace(totp.Issuer)
	switch {
	case issuer == "":
		add("security.totp.issuer: 必填")
	case utf8.RuneCountInString(issuer) > 32:
		add("security.totp.issuer: 最多 32 字符")
	case hasControlChars(issuer):
		add("security.totp.issuer: 不能包含控制字符")
	}
	if totp.ChallengeTTLMinutes < 1 || totp.ChallengeTTLMinutes > 15 {
		add("security.totp.challenge_ttl_minutes: 必须在 1-15")
	} else if c.Security.SessionIdleMinutes > 0 && totp.ChallengeTTLMinutes > c.Security.SessionIdleMinutes {
		add("security.totp.challenge_ttl_minutes: 不得大于 security.session_idle_minutes")
	}
	if totp.PerMinute < 1 || totp.PerMinute > 60 {
		add("security.totp.per_minute: 必须在 1-60")
	}
	if totp.LockAfter < 1 || totp.LockAfter > 100 {
		add("security.totp.lock_after: 必须在 1-100")
	}
	if totp.LockMinutes < 1 || totp.LockMinutes > 120 {
		add("security.totp.lock_minutes: 必须在 1-120")
	}
	return problems
}

func (c *Config) oidcProblems() []string {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	oidc := c.Security.OIDC
	if d := oidc.DiscoveryTimeout.Duration(); d < time.Second || d > 30*time.Second {
		add("security.oidc.discovery_timeout: 必须在 1s-30s")
	}
	if oidc.StateTTLMinutes < 5 || oidc.StateTTLMinutes > 15 {
		add("security.oidc.state_ttl_minutes: 必须在 5-15")
	}
	if oidc.Enabled && len(oidc.Providers) == 0 {
		add("security.oidc.providers: enabled=true 时至少需要一个 provider")
	}
	if len(oidc.Providers) > 4 {
		add("security.oidc.providers: 最多 4 个 provider")
	}

	seen := map[string]bool{}
	for i, p := range oidc.Providers {
		prefix := fmt.Sprintf("security.oidc.providers[%d]", i)
		if !oidcProviderIDPattern.MatchString(p.ID) {
			add("%s.id: 必须匹配 [a-z0-9-]{1,32}", prefix)
		} else if seen[p.ID] {
			add("%s.id: %q 重复", prefix, p.ID)
		} else {
			seen[p.ID] = true
		}

		name := strings.TrimSpace(p.Name)
		switch {
		case name == "":
			add("%s.name: 必填", prefix)
		case utf8.RuneCountInString(name) > 64:
			add("%s.name: 最多 64 字符", prefix)
		case hasControlChars(name):
			add("%s.name: 不能包含控制字符", prefix)
		}

		if p.AllowInsecureHTTP && !c.Server.DevInsecureCookies {
			add("%s.allow_insecure_http: 只有 dev_insecure_cookies=true 时允许", prefix)
		}
		if err := validateOIDCIssuer(p.Issuer, p.AllowInsecureHTTP); err != nil {
			add("%s.issuer: %v", prefix, err)
		}
		if strings.TrimSpace(p.ClientID) == "" {
			add("%s.client_id: 必填", prefix)
		}
		hasEnv := strings.TrimSpace(p.ClientSecretEnv) != ""
		hasFile := strings.TrimSpace(p.ClientSecretFile) != ""
		if hasEnv && hasFile {
			add("%s: client_secret_env 与 client_secret_file 只能设置一个", prefix)
		} else if !hasEnv && !hasFile {
			add("%s: client_secret_env 或 client_secret_file 必须设置一个", prefix)
		}
		if len(p.Scopes) > 0 && (!slices.Contains(p.Scopes, "openid") || !slices.Contains(p.Scopes, "email")) {
			add("%s.scopes: 必须包含 openid 与 email", prefix)
		}
		switch p.TokenAuthMethod {
		case "", "client_secret_basic", "client_secret_post":
		default:
			add("%s.token_auth_method: 必须是 client_secret_basic / client_secret_post", prefix)
		}
	}
	return problems
}

// validateOIDCIssuer requires an absolute URL; plain http is only accepted for
// a provider that explicitly opted into local testing.
func validateOIDCIssuer(raw string, allowInsecure bool) error {
	parsed, err := url.Parse(raw)
	if err != nil || !parsed.IsAbs() || parsed.Host == "" {
		return fmt.Errorf("必须是绝对 URL")
	}
	switch parsed.Scheme {
	case "https":
	case "http":
		if !allowInsecure {
			return fmt.Errorf("必须是 https://（仅 allow_insecure_http=true 的本地测试允许 http）")
		}
	default:
		return fmt.Errorf("只允许 https://（本地测试可显式允许 http://）")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("不能包含查询串或片段")
	}
	return nil
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func (c *Config) geoProblems() []string {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	switch c.Geo.Provider {
	case "dbip", "geolite2":
	default:
		add("geo.provider: 只支持 dbip / geolite2")
	}
	switch c.Geo.OnlineProvider {
	case "ipwhois":
	default:
		add("geo.online_provider: 只支持 ipwhois")
	}
	if c.Geo.Timeout.Duration() <= 0 {
		add("geo.timeout: 必须大于 0")
	}
	if c.Geo.MaxStaleness.Duration() <= 0 {
		add("geo.max_staleness: 必须大于 0（按小时配置，例如 1080h）")
	}
	switch c.Geo.OnMissing {
	case "skip_rename", "fail_job":
	default:
		add("geo.on_missing: 必须是 skip_rename / fail_job")
	}
	switch c.Geo.OnStale {
	case "warn", "skip_rename", "block":
	default:
		add("geo.on_stale: 必须是 warn / skip_rename / block")
	}
	switch c.Geo.OnLookupError {
	case "keep", "unknown":
	default:
		add("geo.on_lookup_error: 必须是 keep / unknown")
	}

	if c.Geo.DNS.Timeout.Duration() <= 0 {
		add("geo.dns.timeout: 必须大于 0")
	}
	if c.Geo.DNS.MaxAddresses < 1 || c.Geo.DNS.MaxAddresses > 32 {
		add("geo.dns.max_addresses: 必须在 1-32")
	}
	if c.Geo.Cache.MemoryTTL.Duration() <= 0 {
		add("geo.cache.memory_ttl: 必须大于 0")
	}
	if c.Geo.Cache.PersistTTL.Duration() <= 0 {
		add("geo.cache.persist_ttl: 必须大于 0")
	}

	if c.Geo.Naming.SeqWidth < 2 || c.Geo.Naming.SeqWidth > 3 {
		add("geo.naming.seq_width: 必须在 2-3")
	}
	if err := validateGeoTemplate(c.Geo.Naming.Template); err != nil {
		add("geo.naming.template: %v", err)
	}
	if c.Geo.Naming.Enabled {
		candidates := make([]string, 0, 2)
		if c.Geo.Database != "" {
			candidates = append(candidates, c.Geo.Database)
		}
		candidates = append(candidates, c.GeoDefaultDatabasePath())
		available := false
		for _, path := range candidates {
			if info, err := os.Stat(path); err == nil && !info.IsDir() {
				available = true
				break
			}
		}
		if !available && !embeddedGeoDatabase() {
			add("geo.naming.enabled: 需要可用的 MMDB 文件（已检查 %s，且二进制未内置 MMDB）", strings.Join(candidates, "、"))
		}
	}

	admin := c.Geo.Admin
	if strings.TrimSpace(admin.IncomingDir) == "" {
		add("geo.admin.incoming_dir: 必填")
	} else {
		cleaned := filepath.Clean(admin.IncomingDir)
		if filepath.IsAbs(admin.IncomingDir) || cleaned == ".." ||
			strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
			add("geo.admin.incoming_dir: 必须是 data/geo 下的相对路径")
		}
	}
	if admin.MaxFileBytes <= 0 || admin.MaxFileBytes > 200<<20 {
		add("geo.admin.max_file_bytes: 必须在 1-209715200")
	}
	if admin.MaxDecompressedBytes <= 0 || admin.MaxDecompressedBytes > 100<<20 {
		add("geo.admin.max_decompressed_bytes: 必须在 1-104857600")
	}
	if admin.KeepRetired < 0 || admin.KeepRetired > 5 {
		add("geo.admin.keep_retired: 必须在 0-5")
	}
	if admin.PreviewLimit < 50 || admin.PreviewLimit > 1000 {
		add("geo.admin.preview_limit: 必须在 50-1000")
	}
	return problems
}

var geoPlaceholderPattern = regexp.MustCompile(`\{([^{}]*)\}`)

// validateGeoTemplate accepts only the fixed placeholders from specs/13 §5.1.
func validateGeoTemplate(template string) error {
	if strings.TrimSpace(template) == "" {
		return fmt.Errorf("不能为空")
	}
	for _, match := range geoPlaceholderPattern.FindAllStringSubmatch(template, -1) {
		switch match[1] {
		case "flag", "name_zh", "name_en", "code", "seq", "original":
		default:
			return fmt.Errorf("未知占位符 %s（只允许 {flag}、{name_zh}、{name_en}、{code}、{seq}、{original}）", match[0])
		}
	}
	if rest := geoPlaceholderPattern.ReplaceAllString(template, ""); strings.ContainsAny(rest, "{}") {
		return fmt.Errorf("占位符大括号不匹配")
	}
	return nil
}

func (c *Config) mailNotificationProblems() []string {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	nodeDiff := c.Mail.NodeDiff
	if nodeDiff.MaxNodes < 1 || nodeDiff.MaxNodes > 10000 {
		add("mail.node_diff.max_nodes: 必须在 1-10000")
	}
	if nodeDiff.MaxListed < 1 || nodeDiff.MaxListed > 50 {
		add("mail.node_diff.max_listed: 必须在 1-50")
	}
	if nodeDiff.MaxListed > nodeDiff.MaxNodes {
		add("mail.node_diff.max_listed: 不得大于 max_nodes")
	}

	digest := c.Mail.Digest
	if err := validateFiveFieldCron(digest.Cron); err != nil {
		add("mail.digest.cron: %v", err)
	}
	if digest.CatchupHours < 0 || digest.CatchupHours > 48 {
		add("mail.digest.catchup_hours: 必须在 0-48")
	}
	if digest.MaxArtifacts < 1 || digest.MaxArtifacts > 10 {
		add("mail.digest.max_artifacts: 必须在 1-10")
	}
	if digest.UnsubscribeTTLDays < 1 || digest.UnsubscribeTTLDays > 90 {
		add("mail.digest.unsubscribe_ttl_days: 必须在 1-90")
	}

	bounce := c.Mail.Bounce
	if d := bounce.DSNScanInterval.Duration(); d < 10*time.Second || d > 24*time.Hour {
		add("mail.bounce.dsn_scan_interval: 必须在 10s-24h")
	}
	if bounce.DSNMaxBytes < 64*1024 || bounce.DSNMaxBytes > 10*1024*1024 {
		add("mail.bounce.dsn_max_bytes: 必须在 64KiB-10MiB")
	}
	if bounce.DSNDir != "" {
		if err := validateRelativeDir(bounce.DSNDir); err != nil {
			add("mail.bounce.dsn_dir: %v", err)
		}
	} else if bounce.DSNEnabled {
		add("mail.bounce.dsn_dir: dsn_enabled=true 时必填")
	}
	return problems
}

// credential source names; secret values are read by the storage backend at
// startup, never by configuration validation.
func (c *Config) storageProblems() []string {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	storage := c.Storage
	switch storage.Type {
	case "local", "s3":
	default:
		add("storage.type: 必须是 local / s3")
	}
	switch storage.ReadFallback {
	case "none", "local", "s3":
	default:
		add("storage.read_fallback: 必须是 none / local / s3")
	}

	const maxCacheBytes = int64(64) << 30 // 64 GiB
	if storage.Cache.MaxBytes < 0 || storage.Cache.MaxBytes > maxCacheBytes {
		add("storage.cache.max_bytes: 必须在 0-68719476736（64 GiB）")
	}
	if d := storage.Cache.TTL.Duration(); d < time.Hour || d > 720*time.Hour {
		add("storage.cache.ttl: 必须在 1h-720h")
	}

	s3 := storage.S3
	if s3.Endpoint == "" {
		if storage.Type == "s3" {
			add("storage.s3.endpoint: storage.type=s3 时必填")
		}
	} else if err := validateS3Endpoint(s3.Endpoint, s3.AllowInsecureEndpoint); err != nil {
		add("storage.s3.endpoint: %v", err)
	}
	if storage.Type == "s3" && strings.TrimSpace(s3.Bucket) == "" {
		add("storage.s3.bucket: storage.type=s3 时必填")
	}
	if strings.HasPrefix(s3.Prefix, "/") {
		add("storage.s3.prefix: 不能以 / 开头")
	}
	if strings.Contains(s3.Prefix, "..") {
		add("storage.s3.prefix: 不能包含 ..")
	}
	if strings.Contains(s3.Prefix, `\`) {
		add("storage.s3.prefix: 不能包含反斜杠")
	}

	accessEnv := strings.TrimSpace(s3.AccessKeyEnv)
	accessFile := strings.TrimSpace(s3.AccessKeyFile)
	switch {
	case accessEnv != "" && accessFile != "":
		add("storage.s3: access_key_env 与 access_key_file 只能设置一个")
	case storage.Type == "s3" && accessEnv == "" && accessFile == "":
		add("storage.s3: storage.type=s3 时必须配置 access_key_env 或 access_key_file")
	}

	secretEnv := strings.TrimSpace(s3.SecretKeyEnv)
	secretFile := strings.TrimSpace(s3.SecretKeyFile)
	switch {
	case secretEnv != "" && secretFile != "":
		add("storage.s3: secret_key_env 与 secret_key_file 只能设置一个")
	case storage.Type == "s3" && secretEnv == "" && secretFile == "":
		add("storage.s3: storage.type=s3 时必须配置 secret_key_env 或 secret_key_file")
	}

	if d := s3.Timeout.Duration(); d < 5*time.Second || d > 300*time.Second {
		add("storage.s3.timeout: 必须在 5s-300s")
	}
	return problems
}

// still checks syntax, but does not require exposure controls because no
// listener or route is started.
func (c *Config) metricsProblems() []string {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	metrics := c.Metrics
	switch metrics.Mode {
	case "listener", "path":
	default:
		add("metrics.mode: 必须是 listener / path")
	}
	if !strings.HasPrefix(metrics.Path, "/") || metrics.Path == "/" {
		add("metrics.path: 必须以 / 开头且不能是 /")
	}
	for _, cidr := range metrics.AllowCIDRs {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			add("metrics.allow_cidrs: %q 不是合法 CIDR", cidr)
		}
	}
	if d := metrics.ScrapeTimeout.Duration(); d < time.Second || d > 30*time.Second {
		add("metrics.scrape_timeout: 必须在 1s-30s")
	}

	listenValid := false
	host := ""
	if metrics.Listen != "" {
		parsedHost, port, err := net.SplitHostPort(metrics.Listen)
		switch {
		case err != nil:
			add("metrics.listen: 必须是 host:port")
		case !validPort(port):
			add("metrics.listen: 端口必须在 1-65535")
		default:
			listenValid = true
			host = parsedHost
		}
	} else if metrics.Enabled && metrics.Mode == "listener" {
		add("metrics.listen: listener 模式启用时必填")
	}

	if metrics.Enabled && metrics.Mode == "listener" && listenValid &&
		len(metrics.AllowCIDRs) == 0 && !metricsLocalHost(host) {
		add("metrics.listen: 监听非回环/私有地址时必须配置 allow_cidrs")
	}
	return problems
}

func (c *Config) downloadProblems() []string {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	quota := c.Download.Quota
	if quota.DailyCount < 0 || quota.DailyCount > 1000000 {
		add("download.quota.daily_count: 必须在 0-1000000")
	}
	if quota.LinkDailyCount < 0 || quota.LinkDailyCount > 1000000 {
		add("download.quota.link_daily_count: 必须在 0-1000000")
	}
	const maxQuotaBytes = int64(1) << 40 // 1 TiB
	if quota.DailyBytes < 0 || quota.DailyBytes > maxQuotaBytes {
		add("download.quota.daily_bytes: 必须在 0-1099511627776（1 TiB）")
	}
	if quota.LinkDailyBytes < 0 || quota.LinkDailyBytes > maxQuotaBytes {
		add("download.quota.link_daily_bytes: 必须在 0-1099511627776（1 TiB）")
	}
	if quota.Timezone != "" {
		if _, err := time.LoadLocation(quota.Timezone); err != nil {
			add("download.quota.timezone: %q 不是合法 IANA 时区", quota.Timezone)
		}
	}
	return problems
}

func validateS3Endpoint(raw string, allowInsecure bool) error {
	parsed, err := url.Parse(raw)
	if err != nil || !parsed.IsAbs() || parsed.Host == "" {
		return fmt.Errorf("必须是绝对 URL")
	}
	if parsed.User != nil {
		return fmt.Errorf("不能包含用户信息；凭证只能通过环境变量或文件提供")
	}
	switch parsed.Scheme {
	case "https":
	case "http":
		if !allowInsecure {
			return fmt.Errorf("默认必须使用 https://（仅 allow_insecure_endpoint=true 时允许 http://）")
		}
	default:
		return fmt.Errorf("只允许 https://（仅显式允许时可使用 http://）")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("不能包含查询串或片段")
	}
	return nil
}

// validateFiveFieldCron rejects descriptors and second-level schedules so the
// digest cron stays a standard 5-field expression.
func validateFiveFieldCron(raw string) error {
	if len(strings.Fields(raw)) != 5 {
		return fmt.Errorf("必须是 5 段 cron")
	}
	if _, err := cron.ParseStandard(raw); err != nil {
		return err
	}
	return nil
}

func validateRelativeDir(raw string) error {
	if filepath.IsAbs(raw) || filepath.VolumeName(raw) != "" ||
		strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, `\`) {
		return fmt.Errorf("必须是相对路径")
	}
	cleaned := filepath.Clean(raw)
	if cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return fmt.Errorf("不能包含 ..")
	}
	return nil
}

// metricsLocalHost reports whether a listener host is loopback, private or
// link-local. Hostnames other than localhost are treated as public because
// resolving them during configuration validation would be unreliable.
func metricsLocalHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

func validPort(port string) bool {
	n, err := strconv.Atoi(port)
	if err != nil {
		return false
	}
	return n >= 1 && n <= 65535
}

func validateHTTPURL(raw string, required bool) error {
	if raw == "" {
		if required {
			return fmt.Errorf("必填")
		}
		return nil
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("必须是绝对 URL")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("只允许 http / https")
	}
	return nil
}
