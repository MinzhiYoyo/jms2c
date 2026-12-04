package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Duration is a YAML duration string such as "5s" or "24h".
type Duration time.Duration

func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.ScalarNode {
		return fmt.Errorf("duration must be a string")
	}
	if value.Value == "" {
		*d = 0
		return nil
	}
	parsed, err := time.ParseDuration(value.Value)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", value.Value, err)
	}
	*d = Duration(parsed)
	return nil
}

func (d Duration) Duration() time.Duration { return time.Duration(d) }
func (d Duration) String() string          { return time.Duration(d).String() }

type Config struct {
	Admin     AdminConfig     `yaml:"admin"`
	Server    ServerConfig    `yaml:"server"`
	Data      DataConfig      `yaml:"data"`
	Security  SecurityConfig  `yaml:"security"`
	SMTP      SMTPConfig      `yaml:"smtp"`
	Mail      MailConfig      `yaml:"mail"`
	Retention RetentionConfig `yaml:"retention"`
	Storage   StorageConfig   `yaml:"storage"`
	Metrics   MetricsConfig   `yaml:"metrics"`
	Download  DownloadConfig  `yaml:"download"`
	Audit     AuditConfig     `yaml:"audit"`
	Geo       GeoConfig       `yaml:"geo"`
	Logging   LoggingConfig   `yaml:"logging"`
	Jobs      []JobConfig     `yaml:"jobs"`
}

// AdminConfig 是 R3 的唯一管理员配置；不保存密码，密码由应用生成。
type AdminConfig struct {
	Email string `yaml:"email"`
}

type ServerConfig struct {
	Listen             string   `yaml:"listen"`
	PublicURL          string   `yaml:"public_url"`
	TrustedProxies     []string `yaml:"trusted_proxies"`
	Timezone           string   `yaml:"timezone"`
	CookieSecure       bool     `yaml:"cookie_secure"`
	DevInsecureCookies bool     `yaml:"dev_insecure_cookies"`
	ReadHeaderTimeout  Duration `yaml:"read_header_timeout"`
	ReadTimeout        Duration `yaml:"read_timeout"`
	WriteTimeout       Duration `yaml:"write_timeout"`
	IdleTimeout        Duration `yaml:"idle_timeout"`
	ShutdownTimeout    Duration `yaml:"shutdown_timeout"`
	MaxBodyBytes       int64    `yaml:"max_body_bytes"`
}

type DataConfig struct {
	Dir          string `yaml:"dir"`
	ArtifactKeep int    `yaml:"artifact_keep"`
}

type SecurityConfig struct {
	Global              GlobalRateConfig `yaml:"global"`
	SessionIdleMinutes  int              `yaml:"session_idle_minutes"`
	SessionRememberDays int              `yaml:"session_remember_days"`
	SessionTouchSeconds int              `yaml:"session_touch_seconds"`
	Argon2              Argon2Config     `yaml:"argon2"`
	// RateLimit 是 R3 敏感操作限速；旧的 security.login/download 继续保留以兼容旧配置。
	RateLimit       RateLimitConfig     `yaml:"rate_limit"`
	Login           RateLimitLogin      `yaml:"login"`
	Forgot          RateLimitForgot     `yaml:"forgot"`
	Download        RateLimitDownload   `yaml:"download"`
	InviteTTLHours  int                 `yaml:"invite_ttl_hours"`
	ResetTTLMinutes int                 `yaml:"reset_ttl_minutes"`
	StoreRawIP      bool                `yaml:"store_raw_ip"`
	Links           LinksConfig         `yaml:"links"`
	Impersonation   ImpersonationConfig `yaml:"impersonation"`
	TOTP            TOTPConfig          `yaml:"totp"`
	OIDC            OIDCConfig          `yaml:"oidc"`
}

type LinksConfig struct {
	MaxPerUser           int  `yaml:"max_per_user"`
	NameMaxLen           int  `yaml:"name_max_len"`
	CreatePerHour        int  `yaml:"create_per_hour"`
	LastUsedTouchSeconds int  `yaml:"last_used_touch_seconds"`
	AcceptLegacyTokens   bool `yaml:"accept_legacy_tokens"`
}

// ImpersonationConfig controls read-only admin impersonation
type ImpersonationConfig struct {
	Enabled       bool `yaml:"enabled"`
	TTLMinutes    int  `yaml:"ttl_minutes"`
	StartPerHour  int  `yaml:"start_per_hour"`
	RequireReason bool `yaml:"require_reason"`
}

// TOTPConfig controls two-factor authentication
type TOTPConfig struct {
	Enabled             bool   `yaml:"enabled"`
	Issuer              string `yaml:"issuer"`
	UserEnrollment      bool   `yaml:"user_enrollment"`
	ChallengeTTLMinutes int    `yaml:"challenge_ttl_minutes"`
	PerMinute           int    `yaml:"per_minute"`
	LockAfter           int    `yaml:"lock_after"`
	LockMinutes         int    `yaml:"lock_minutes"`
}

// Client secrets are read from an environment variable or a file at runtime;
// configuration only stores the location.
type OIDCConfig struct {
	Enabled          bool                 `yaml:"enabled"`
	DiscoveryTimeout Duration             `yaml:"discovery_timeout"`
	StateTTLMinutes  int                  `yaml:"state_ttl_minutes"`
	Providers        []OIDCProviderConfig `yaml:"providers"`
}

// OIDCProviderConfig is one configured identity provider.
type OIDCProviderConfig struct {
	ID                 string       `yaml:"id"`
	Name               string       `yaml:"name"`
	Issuer             string       `yaml:"issuer"`
	ClientID           string       `yaml:"client_id"`
	ClientSecretEnv    string       `yaml:"client_secret_env"`
	ClientSecretFile   string       `yaml:"client_secret_file"`
	Scopes             []string     `yaml:"scopes"`
	EmailClaim         string       `yaml:"email_claim"`
	EmailVerifiedClaim string       `yaml:"email_verified_claim"`
	TokenAuthMethod    string       `yaml:"token_auth_method"`
	AutoBindByEmail    OptionalBool `yaml:"auto_bind_by_email"`
	AllowInsecureHTTP  bool         `yaml:"allow_insecure_http"`
}

// AutoBindByEmailEnabled reports whether first-login email binding is allowed.
// The field defaults to true when the YAML key is absent.
func (p OIDCProviderConfig) AutoBindByEmailEnabled() bool {
	return p.AutoBindByEmail.Or(true)
}

// OptionalBool is a YAML boolean that remembers whether the key was present.
// It gives oidc.providers[].auto_bind_by_email a true default while still
// accepting an explicit false.
type OptionalBool struct {
	Value bool
	Set   bool
}

func (b *OptionalBool) UnmarshalYAML(value *yaml.Node) error {
	var v bool
	if err := value.Decode(&v); err != nil {
		return fmt.Errorf("必须是 true 或 false：%w", err)
	}
	b.Value = v
	b.Set = true
	return nil
}

// Or returns the configured value, or def when the YAML key is absent.
func (b OptionalBool) Or(def bool) bool {
	if !b.Set {
		return def
	}
	return b.Value
}

type Argon2Config struct {
	MemoryKiB   int `yaml:"memory_kib"`
	Iterations  int `yaml:"iterations"`
	Parallelism int `yaml:"parallelism"`
}

type GlobalRateConfig struct {
	PerMinute int `yaml:"per_minute"`
}

type RateLimitLogin struct {
	PerMinute   int `yaml:"per_minute"`
	LockAfter   int `yaml:"lock_after"`
	LockMinutes int `yaml:"lock_minutes"`
}

type RateLimitForgot struct {
	PerEmailPerHour int `yaml:"per_email_per_hour"`
	PerIPPerHour    int `yaml:"per_ip_per_hour"`
}

type RateLimitDownload struct {
	PerMinute int `yaml:"per_minute"`
}

// 每项都独立配置，限速逻辑不得在代码里写死数值。
type RateLimitConfig struct {
	Login              RateLimitLogin              `yaml:"login"`
	PasswordChange     RateLimitPasswordChange     `yaml:"password_change"`
	AdminPasswordReset RateLimitAdminPasswordReset `yaml:"admin_password_reset"`
	LinkRotate         RateLimitLinkRotate         `yaml:"link_rotate"`
	Download           RateLimitDownloadToken      `yaml:"download"`
	InvalidToken       RateLimitInvalidToken       `yaml:"invalid_token"`
	UserCreate         RateLimitUserCreate         `yaml:"user_create"`
	EmailChange        RateLimitEmailChange        `yaml:"email_change"`
	AccountToggle      RateLimitAccountToggle      `yaml:"account_toggle"`
	MailResend         RateLimitMailResend         `yaml:"mail_resend"`
	JobRun             RateLimitJobRun             `yaml:"job_run"`
	ScheduleChange     RateLimitScheduleChange     `yaml:"schedule_change"`
}

type RateLimitPasswordChange struct {
	PerUserPerHour int `yaml:"per_user_per_hour"`
	PerIPPerHour   int `yaml:"per_ip_per_hour"`
}

type RateLimitAdminPasswordReset struct {
	PerAdminPerHour  int `yaml:"per_admin_per_hour"`
	PerTargetPerHour int `yaml:"per_target_per_hour"`
}

type RateLimitLinkRotate struct {
	UserPerHour   int `yaml:"user_per_hour"`
	AdminPerHour  int `yaml:"admin_per_hour"`
	TargetPerHour int `yaml:"target_per_hour"`
}

type RateLimitDownloadToken struct {
	PerTokenPerMinute int `yaml:"per_token_per_minute"`
}

type RateLimitInvalidToken struct {
	PerIPPerMinute int `yaml:"per_ip_per_minute"`
}

type RateLimitUserCreate struct {
	PerAdminPerHour int `yaml:"per_admin_per_hour"`
}

type RateLimitEmailChange struct {
	PerAdminPerHour int `yaml:"per_admin_per_hour"`
}

type RateLimitAccountToggle struct {
	PerAdminPerHour int `yaml:"per_admin_per_hour"`
}

type RateLimitMailResend struct {
	PerAdminPerHour     int `yaml:"per_admin_per_hour"`
	PerRecipientPerHour int `yaml:"per_recipient_per_hour"`
}

type RateLimitJobRun struct {
	PerAdminPerHour int `yaml:"per_admin_per_hour"`
}

type RateLimitScheduleChange struct {
	PerAdminPerHour int `yaml:"per_admin_per_hour"`
}

type SMTPConfig struct {
	Host          string   `yaml:"host"`
	Port          int      `yaml:"port"`
	Username      string   `yaml:"username"`
	PasswordEnv   string   `yaml:"password_env"`
	PasswordFile  string   `yaml:"password_file"`
	FromAddress   string   `yaml:"from_address"`
	FromName      string   `yaml:"from_name"`
	TLS           string   `yaml:"tls"`
	AllowInsecure bool     `yaml:"allow_insecure"`
	Timeout       Duration `yaml:"timeout"`
}

type MailConfig struct {
	ProductName         string `yaml:"product_name"`
	PerUserPerHour      int    `yaml:"per_user_per_hour"`
	OutboxRetentionDays int    `yaml:"outbox_retention_days"`
	// Deprecated: 仅为兼容旧 YAML 保留，避免 KnownFields(true) 拒绝旧配置；
	// 不再影响更新邮件收件人，收件人只由 users.notify_updates 决定。
	AdminNotifyUpdates       bool `yaml:"admin_notify_updates"`
	ExpiryReminderHour       int  `yaml:"expiry_reminder_hour"`
	ExpiryReminderDays       int  `yaml:"expiry_reminder_days"`
	ExpiryReminderRepeatDays int  `yaml:"expiry_reminder_repeat_days"`

	NodeDiff NodeDiffConfig `yaml:"node_diff"`
	Digest   DigestConfig   `yaml:"digest"`
	Bounce   BounceConfig   `yaml:"bounce"`
}

// NodeDiffConfig controls node-level diffs in artifact update mail
type NodeDiffConfig struct {
	Enabled   bool `yaml:"enabled"`
	MaxNodes  int  `yaml:"max_nodes"`
	MaxListed int  `yaml:"max_listed"`
}

// DigestConfig controls the weekly digest mail
type DigestConfig struct {
	Enabled            bool   `yaml:"enabled"`
	Cron               string `yaml:"cron"`
	CatchupHours       int    `yaml:"catchup_hours"`
	MaxArtifacts       int    `yaml:"max_artifacts"`
	UnsubscribeTTLDays int    `yaml:"unsubscribe_ttl_days"`
}

// BounceConfig controls permanent-bounce suppression and DSN ingestion
// retention.email_bounce_days; that specification defines no separate
// mail.bounce.keep_days key.
type BounceConfig struct {
	Enabled         bool     `yaml:"enabled"`
	DSNEnabled      bool     `yaml:"dsn_enabled"`
	DSNDir          string   `yaml:"dsn_dir"`
	DSNScanInterval Duration `yaml:"dsn_scan_interval"`
	DSNMaxBytes     int64    `yaml:"dsn_max_bytes"`
}

// StorageConfig controls artifact storage backends
type StorageConfig struct {
	Type         string             `yaml:"type"`
	ReadFallback string             `yaml:"read_fallback"`
	Cache        StorageCacheConfig `yaml:"cache"`
	S3           S3Config           `yaml:"s3"`
}

type StorageCacheConfig struct {
	MaxBytes int64    `yaml:"max_bytes"`
	TTL      Duration `yaml:"ttl"`
}

// S3Config holds S3-compatible endpoint settings. It intentionally stores only
// credential source names, never credential values.
type S3Config struct {
	Endpoint              string   `yaml:"endpoint"`
	Region                string   `yaml:"region"`
	Bucket                string   `yaml:"bucket"`
	Prefix                string   `yaml:"prefix"`
	PathStyle             bool     `yaml:"path_style"`
	AccessKeyEnv          string   `yaml:"access_key_env"`
	SecretKeyEnv          string   `yaml:"secret_key_env"`
	SessionTokenEnv       string   `yaml:"session_token_env"`
	AccessKeyFile         string   `yaml:"access_key_file"`
	SecretKeyFile         string   `yaml:"secret_key_file"`
	AllowInsecureEndpoint bool     `yaml:"allow_insecure_endpoint"`
	Timeout               Duration `yaml:"timeout"`
	RequireHealth         bool     `yaml:"require_health"`
}

// MetricsConfig controls Prometheus exposition
type MetricsConfig struct {
	Enabled        bool     `yaml:"enabled"`
	Mode           string   `yaml:"mode"`
	Path           string   `yaml:"path"`
	Listen         string   `yaml:"listen"`
	AllowCIDRs     []string `yaml:"allow_cidrs"`
	IncludeRuntime bool     `yaml:"include_runtime"`
	ScrapeTimeout  Duration `yaml:"scrape_timeout"`
}

// DownloadConfig controls per-user and per-link download quotas
// quota enforcement.
type DownloadConfig struct {
	Quota DownloadQuotaConfig `yaml:"quota"`
}

type DownloadQuotaConfig struct {
	DailyCount     int    `yaml:"daily_count"`
	DailyBytes     int64  `yaml:"daily_bytes"`
	LinkDailyCount int    `yaml:"link_daily_count"`
	LinkDailyBytes int64  `yaml:"link_daily_bytes"`
	Timezone       string `yaml:"timezone"`
	ExemptAdmins   bool   `yaml:"exempt_admins"`
}

type RetentionConfig struct {
	DownloadDays int `yaml:"download_days"`
	AuditDays    int `yaml:"audit_days"`
	NodeDays     int `yaml:"node_days"`
	// RunDays 控制 runs 记录保留天数（R3，默认 90）。
	RunDays int `yaml:"run_days"`
	// GeoInactiveDays 控制 geo_assignments inactive 行保留天数（R3，默认 180）。
	GeoInactiveDays   int   `yaml:"geo_inactive_days"`
	DownloadUsageDays int   `yaml:"download_usage_days"`
	EmailBounceDays   int   `yaml:"email_bounce_days"`
	RunLogMaxBytes    int64 `yaml:"run_log_max_bytes"`
}

// AuditConfig controls audit blob body storage added in v0.7
type AuditConfig struct {
	BlobStore BlobStoreConfig `yaml:"blob_store"`
}

// BlobStoreConfig decides whether audit blob bodies are written under
// <data.dir>/audit-blobs and how the GC treats them. Body storage is a
// high-sensitivity feature: enabled requires acknowledge_sensitive.
type BlobStoreConfig struct {
	Enabled               bool  `yaml:"enabled"`
	AcknowledgeSensitive  bool  `yaml:"acknowledge_sensitive"`
	StoreUpstreamBody     bool  `yaml:"store_upstream_body"`
	StoreDownloadBody     bool  `yaml:"store_download_body"`
	StoreHTTPBody         bool  `yaml:"store_http_body"`
	MaxBlobBytes          int64 `yaml:"max_blob_bytes"`
	RequestBodyLimitBytes int64 `yaml:"request_body_limit_bytes"`
	GCEnabled             bool  `yaml:"gc_enabled"`
	GCGraceHours          int   `yaml:"gc_grace_hours"`
	GCBatchRows           int   `yaml:"gc_batch_rows"`
}

// DefaultGeoDatabaseName is the MMDB file looked up under <data.dir>/geo/ when
// geo.database is empty.
const DefaultGeoDatabaseName = "dbip-country-lite.mmdb"

// GeoConfig controls offline country lookup, optional online fallback, DNS
type GeoConfig struct {
	Enabled             bool            `yaml:"enabled"`
	Provider            string          `yaml:"provider"`
	Database            string          `yaml:"database"`
	AllowOnlineFallback bool            `yaml:"allow_online_fallback"`
	OnlineProvider      string          `yaml:"online_provider"`
	Timeout             Duration        `yaml:"timeout"`
	MaxStaleness        Duration        `yaml:"max_staleness"`
	OnMissing           string          `yaml:"on_missing"`
	OnStale             string          `yaml:"on_stale"`
	OnLookupError       string          `yaml:"on_lookup_error"`
	DNS                 GeoDNSConfig    `yaml:"dns"`
	Cache               GeoCacheConfig  `yaml:"cache"`
	Admin               GeoAdminConfig  `yaml:"admin"`
	Naming              GeoNamingConfig `yaml:"naming"`
}

// GeoAdminConfig controls MMDB upload and preview limits
type GeoAdminConfig struct {
	IncomingDir          string `yaml:"incoming_dir"`
	MaxFileBytes         int64  `yaml:"max_file_bytes"`
	MaxDecompressedBytes int64  `yaml:"max_decompressed_bytes"`
	KeepRetired          int    `yaml:"keep_retired"`
	PreviewLimit         int    `yaml:"preview_limit"`
}

type GeoDNSConfig struct {
	Enabled         bool     `yaml:"enabled"`
	Timeout         Duration `yaml:"timeout"`
	MaxAddresses    int      `yaml:"max_addresses"`
	PrivateSuffixes []string `yaml:"private_suffixes"`
}

type GeoCacheConfig struct {
	MemoryTTL  Duration `yaml:"memory_ttl"`
	PersistTTL Duration `yaml:"persist_ttl"`
}

type GeoNamingConfig struct {
	Enabled              bool              `yaml:"enabled"`
	Template             string            `yaml:"template"`
	SeqWidth             int               `yaml:"seq_width"`
	StableSlots          bool              `yaml:"stable_slots"`
	RenumberOnRun        bool              `yaml:"renumber_on_run"`
	Labels               GeoLabels         `yaml:"labels"`
	CountryNameOverrides map[string]string `yaml:"country_name_overrides"`
	// EnabledSet 记录 YAML 是否显式写了 enabled，供 R3 的“缺省 true”使用。
	EnabledSet bool `yaml:"-"`
}

// UnmarshalYAML 保留 enabled 键是否出现的信息：缺省时 Load 会补 true，
func (n *GeoNamingConfig) UnmarshalYAML(value *yaml.Node) error {
	type plain GeoNamingConfig
	// 在已有默认值上解码，未出现的字段保留 Default() 的默认。
	if err := value.Decode((*plain)(n)); err != nil {
		return err
	}
	var presence struct {
		Enabled *bool `yaml:"enabled"`
	}
	if err := value.Decode(&presence); err != nil {
		return err
	}
	n.EnabledSet = presence.Enabled != nil
	if presence.Enabled != nil {
		n.Enabled = *presence.Enabled
	}
	return nil
}

// GeoLabels are the display words for synthetic country codes.
type GeoLabels struct {
	Unknown    string `yaml:"unknown"`
	Private    string `yaml:"private"`
	Unresolved string `yaml:"unresolved"`
	Multi      string `yaml:"multi"`
}

type LoggingConfig struct {
	Level      string `yaml:"level"`
	Format     string `yaml:"format"`
	File       string `yaml:"file"`
	MaxSizeMiB int    `yaml:"max_size_mib"`
	MaxBackups int    `yaml:"max_backups"`
}

type JobConfig struct {
	Name        string         `yaml:"name"`
	Slug        string         `yaml:"slug"`
	Filename    string         `yaml:"filename"`
	ContentType string         `yaml:"content_type"`
	Cron        string         `yaml:"cron"`
	Timeout     Duration       `yaml:"timeout"`
	Source      SourceConfig   `yaml:"source"`
	Renderer    RendererConfig `yaml:"renderer"`
}

type SourceConfig struct {
	Type                 string `yaml:"type"`
	ServiceURL           string `yaml:"service_url"`
	TrafficURL           string `yaml:"traffic_url"`
	AllowPrivateNetworks bool   `yaml:"allow_private_networks"`
	// MaxResponseBytes 限制单次上游响应体，默认 10 MiB（R3）。
	MaxResponseBytes int64 `yaml:"max_response_bytes"`
	// MaxRedirects 是抓取上游时允许的重定向上限，默认 3；0 表示不跟随。
	MaxRedirects int `yaml:"max_redirects"`
	// 记录 YAML 是否显式写了两个上限，供 applyJobDefaults 区分“缺省”和 0。
	MaxResponseBytesSet bool `yaml:"-"`
	MaxRedirectsSet     bool `yaml:"-"`
}

// UnmarshalYAML 保留两个上限字段是否出现的信息：max_redirects 的显式 0
// 表示不跟随重定向，不能被默认值覆盖。
func (s *SourceConfig) UnmarshalYAML(value *yaml.Node) error {
	type plain SourceConfig
	if err := value.Decode((*plain)(s)); err != nil {
		return err
	}
	var presence struct {
		MaxResponseBytes *int64 `yaml:"max_response_bytes"`
		MaxRedirects     *int   `yaml:"max_redirects"`
	}
	if err := value.Decode(&presence); err != nil {
		return err
	}
	s.MaxResponseBytesSet = presence.MaxResponseBytes != nil
	s.MaxRedirectsSet = presence.MaxRedirects != nil
	return nil
}

// RendererConfig controls the output adapter and its client-facing options for
// the pre-R3 spelling "clash" stays accepted as a compatibility value.
type RendererConfig struct {
	Type          string   `yaml:"type"`
	MixedPort     int      `yaml:"mixed_port"`
	AllowLAN      bool     `yaml:"allow_lan"`
	Mode          string   `yaml:"mode"`
	LogLevel      string   `yaml:"log_level"`
	RulesEntryURL string   `yaml:"rules_entry_url"`
	RulesCacheTTL Duration `yaml:"rules_cache_ttl"`
	// RulesMode selects how rule sets are written to the artifact: "inline"
	// expands each ruleset into individual rules (historical behavior), while
	// "provider" emits RULE-SET rules plus rule-providers.
	RulesMode string `yaml:"rules_mode"`
	// GroupMode selects the proxy-group layout: "simple" emits the two built-in
	// groups and remaps rule targets onto them, while "acl4ssr" keeps the groups
	// and targets declared by the ACL4SSR rules entry.
	GroupMode string            `yaml:"group_mode"`
	DNS       RendererDNSConfig `yaml:"dns"`
}

// RendererDNSConfig controls the rendered dns section. Enable defaults to true;
// EnableSet records whether the YAML key was present so an explicit false wins.
type RendererDNSConfig struct {
	Enable      bool     `yaml:"enable"`
	Nameservers []string `yaml:"nameservers"`
	Fallback    []string `yaml:"fallback"`
	// EnableSet 记录 YAML 是否显式写了 enable，供“缺省 true”使用。
	EnableSet bool `yaml:"-"`
}

// UnmarshalYAML 保留 enable 键是否出现的信息：缺省时 Load 会补 true，
// 显式 false 仍然生效。
func (d *RendererDNSConfig) UnmarshalYAML(value *yaml.Node) error {
	type plain RendererDNSConfig
	if err := value.Decode((*plain)(d)); err != nil {
		return err
	}
	var presence struct {
		Enable *bool `yaml:"enable"`
	}
	if err := value.Decode(&presence); err != nil {
		return err
	}
	d.EnableSet = presence.Enable != nil
	if presence.Enable != nil {
		d.Enable = *presence.Enable
	}
	return nil
}

func Default() Config {
	return Config{
		Server: ServerConfig{
			Listen:             "127.0.0.1:8080",
			Timezone:           "Asia/Shanghai",
			CookieSecure:       true,
			DevInsecureCookies: false,
			ReadHeaderTimeout:  Duration(5 * time.Second),
			ReadTimeout:        Duration(30 * time.Second),
			WriteTimeout:       Duration(120 * time.Second),
			IdleTimeout:        Duration(120 * time.Second),
			ShutdownTimeout:    Duration(30 * time.Second),
			MaxBodyBytes:       1 << 20,
		},
		Data: DataConfig{Dir: "data", ArtifactKeep: 5},
		Security: SecurityConfig{
			Global:              GlobalRateConfig{PerMinute: 300},
			SessionIdleMinutes:  720,
			SessionRememberDays: 7,
			SessionTouchSeconds: 60,
			Argon2:              Argon2Config{MemoryKiB: 65536, Iterations: 3, Parallelism: 2},
			RateLimit: RateLimitConfig{
				Login:              RateLimitLogin{PerMinute: 5, LockAfter: 10, LockMinutes: 15},
				PasswordChange:     RateLimitPasswordChange{PerUserPerHour: 5, PerIPPerHour: 10},
				AdminPasswordReset: RateLimitAdminPasswordReset{PerAdminPerHour: 10, PerTargetPerHour: 5},
				LinkRotate:         RateLimitLinkRotate{UserPerHour: 5, AdminPerHour: 20, TargetPerHour: 5},
				Download:           RateLimitDownloadToken{PerTokenPerMinute: 60},
				InvalidToken:       RateLimitInvalidToken{PerIPPerMinute: 30},
				UserCreate:         RateLimitUserCreate{PerAdminPerHour: 10},
				EmailChange:        RateLimitEmailChange{PerAdminPerHour: 10},
				AccountToggle:      RateLimitAccountToggle{PerAdminPerHour: 30},
				MailResend:         RateLimitMailResend{PerAdminPerHour: 20, PerRecipientPerHour: 5},
				JobRun:             RateLimitJobRun{PerAdminPerHour: 10},
				ScheduleChange:     RateLimitScheduleChange{PerAdminPerHour: 30},
			},
			Login:           RateLimitLogin{PerMinute: 5, LockAfter: 10, LockMinutes: 15},
			Forgot:          RateLimitForgot{PerEmailPerHour: 3, PerIPPerHour: 10},
			Download:        RateLimitDownload{PerMinute: 60},
			InviteTTLHours:  168,
			ResetTTLMinutes: 60,
			Links: LinksConfig{
				MaxPerUser:           10,
				NameMaxLen:           40,
				CreatePerHour:        10,
				LastUsedTouchSeconds: 300,
				AcceptLegacyTokens:   true,
			},
			Impersonation: ImpersonationConfig{
				Enabled:      true,
				TTLMinutes:   15,
				StartPerHour: 10,
			},
			TOTP: TOTPConfig{
				Enabled:             true,
				Issuer:              "JMS",
				ChallengeTTLMinutes: 5,
				PerMinute:           5,
				LockAfter:           10,
				LockMinutes:         15,
			},
			OIDC: OIDCConfig{
				Enabled:          false,
				DiscoveryTimeout: Duration(10 * time.Second),
				StateTTLMinutes:  10,
			},
		},
		SMTP: SMTPConfig{
			Port:        587,
			PasswordEnv: "JMS2C_SMTP_PASSWORD",
			FromName:    "jms2c",
			TLS:         "starttls",
			Timeout:     Duration(30 * time.Second),
		},
		Mail: MailConfig{
			ProductName:              "JMS",
			PerUserPerHour:           20,
			OutboxRetentionDays:      30,
			ExpiryReminderHour:       9,
			ExpiryReminderDays:       7,
			ExpiryReminderRepeatDays: 30,
			NodeDiff: NodeDiffConfig{
				Enabled:   false,
				MaxNodes:  2000,
				MaxListed: 10,
			},
			Digest: DigestConfig{
				Enabled:            false,
				Cron:               "0 9 * * 1",
				CatchupHours:       6,
				MaxArtifacts:       3,
				UnsubscribeTTLDays: 30,
			},
			Bounce: BounceConfig{
				Enabled:         true,
				DSNEnabled:      false,
				DSNDir:          "bounce",
				DSNScanInterval: Duration(time.Minute),
				DSNMaxBytes:     1 << 20,
			},
		},
		Retention: RetentionConfig{
			DownloadDays:      365,
			AuditDays:         365,
			NodeDays:          90,
			RunDays:           90,
			GeoInactiveDays:   180,
			DownloadUsageDays: 90,
			EmailBounceDays:   365,
			RunLogMaxBytes:    1 << 20,
		},
		Storage: StorageConfig{
			Type:         "local",
			ReadFallback: "none",
			Cache: StorageCacheConfig{
				MaxBytes: 512 << 20,
				TTL:      Duration(168 * time.Hour),
			},
			S3: S3Config{
				Region:        "us-east-1",
				Prefix:        "jms2c",
				PathStyle:     true,
				AccessKeyEnv:  "JMS2C_S3_ACCESS_KEY",
				SecretKeyEnv:  "JMS2C_S3_SECRET_KEY",
				Timeout:       Duration(60 * time.Second),
				RequireHealth: true,
			},
		},
		Metrics: MetricsConfig{
			Enabled:        false,
			Mode:           "listener",
			Path:           "/metrics",
			Listen:         "127.0.0.1:9090",
			IncludeRuntime: true,
			ScrapeTimeout:  Duration(5 * time.Second),
		},
		Download: DownloadConfig{
			Quota: DownloadQuotaConfig{ExemptAdmins: true},
		},
		Audit: AuditConfig{BlobStore: BlobStoreConfig{
			Enabled:               false,
			AcknowledgeSensitive:  false,
			StoreUpstreamBody:     true,
			StoreDownloadBody:     false,
			StoreHTTPBody:         false,
			MaxBlobBytes:          10 * 1024 * 1024,
			RequestBodyLimitBytes: 64 * 1024,
			GCEnabled:             true,
			GCGraceHours:          168,
			GCBatchRows:           1000,
		}},
		Geo:     defaultGeoConfig(),
		Logging: LoggingConfig{Level: "info", Format: "json", MaxSizeMiB: 50, MaxBackups: 1},
	}
}

func defaultGeoConfig() GeoConfig {
	return GeoConfig{
		Enabled:        true,
		Provider:       "dbip",
		OnlineProvider: "ipwhois",
		Timeout:        Duration(3 * time.Second),
		MaxStaleness:   Duration(1080 * time.Hour),
		OnMissing:      "skip_rename",
		OnStale:        "warn",
		OnLookupError:  "keep",
		DNS: GeoDNSConfig{
			Enabled:         true,
			Timeout:         Duration(3 * time.Second),
			MaxAddresses:    8,
			PrivateSuffixes: []string{".local", ".lan", ".internal", ".home.arpa"},
		},
		Cache: GeoCacheConfig{
			MemoryTTL:  Duration(24 * time.Hour),
			PersistTTL: Duration(720 * time.Hour),
		},
		Admin: GeoAdminConfig{
			IncomingDir:          "incoming",
			MaxFileBytes:         200 << 20,
			MaxDecompressedBytes: 100 << 20,
			KeepRetired:          2,
			PreviewLimit:         500,
		},
		Naming: GeoNamingConfig{
			Enabled:       false,
			Template:      "{flag} {name_zh} {code} {seq}",
			SeqWidth:      2,
			StableSlots:   true,
			RenumberOnRun: false,
			Labels: GeoLabels{
				Unknown:    "未知",
				Private:    "内网",
				Unresolved: "未解析",
				Multi:      "多地区",
			},
			CountryNameOverrides: map[string]string{},
		},
	}
}

// Load reads a YAML configuration file with strict unknown-field checking.
// dataDirOverride, when non-empty, overrides data.dir.
func Load(path string, dataDirOverride string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("配置文件不存在：%s（参考仓库根目录的 config.yaml 样例）", path)
		}
		return nil, fmt.Errorf("读取配置 %s 失败：%w", path, err)
	}
	defer f.Close()

	cfg := Default()
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("解析配置 %s 失败：%w", path, err)
	}
	if dataDirOverride != "" {
		cfg.Data.Dir = dataDirOverride
	}
	cfg.applySecurityDefaults()
	cfg.applyJobDefaults()
	cfg.applyR3Defaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// applySecurityDefaults fills per-provider OIDC values that cannot live in
// Default() because providers are user-defined. Explicit YAML values win;
// auto_bind_by_email keeps its own presence flag through OptionalBool.
func (c *Config) applySecurityDefaults() {
	for i := range c.Security.OIDC.Providers {
		p := &c.Security.OIDC.Providers[i]
		if len(p.Scopes) == 0 {
			p.Scopes = []string{"openid", "email", "profile"}
		}
		if p.EmailClaim == "" {
			p.EmailClaim = "email"
		}
		if p.EmailVerifiedClaim == "" {
			p.EmailVerifiedClaim = "email_verified"
		}
		if p.TokenAuthMethod == "" {
			p.TokenAuthMethod = "client_secret_basic"
		}
	}
}

// applyR3Defaults 补齐 R3 中“缺省 true”的字段。geo.naming.enabled 的旧默认是
// false；配置文件未写该键时按 R3 目标设计启用，显式 false 仍然保留。
func (c *Config) applyR3Defaults() {
	if !c.Geo.Naming.EnabledSet && !c.Geo.Naming.Enabled {
		c.Geo.Naming.Enabled = true
	}
}

func (c *Config) applyJobDefaults() {
	for i := range c.Jobs {
		job := &c.Jobs[i]
		if job.Timeout == 0 {
			job.Timeout = Duration(2 * time.Minute)
		}
		applyRendererDefaults(&job.Renderer)
		// R3 上游抓取上限；只有 YAML 未写该键时才补默认值，
		// max_redirects 的显式 0 保留为“不跟随”。
		if !job.Source.MaxResponseBytesSet && job.Source.MaxResponseBytes == 0 {
			job.Source.MaxResponseBytes = 10 * 1024 * 1024
		}
		if !job.Source.MaxRedirectsSet && job.Source.MaxRedirects == 0 {
			job.Source.MaxRedirects = 3
		}
	}
}

// applyRendererDefaults fills the renderer defaults. Type, mode and log_level
// are normalized to lower case; "clash" is kept as the compatibility spelling
// of the mihomo adapter. dns.enable uses EnableSet so an explicit false wins.
func applyRendererDefaults(r *RendererConfig) {
	if strings.TrimSpace(r.Type) == "" {
		r.Type = "mihomo"
	} else {
		r.Type = strings.ToLower(strings.TrimSpace(r.Type))
	}
	if r.MixedPort == 0 {
		r.MixedPort = 7890
	}
	if strings.TrimSpace(r.Mode) == "" {
		r.Mode = "rule"
	} else {
		r.Mode = strings.ToLower(strings.TrimSpace(r.Mode))
	}
	if strings.TrimSpace(r.LogLevel) == "" {
		r.LogLevel = "info"
	} else {
		r.LogLevel = strings.ToLower(strings.TrimSpace(r.LogLevel))
	}
	if strings.TrimSpace(r.RulesMode) == "" {
		r.RulesMode = "inline"
	} else {
		r.RulesMode = strings.ToLower(strings.TrimSpace(r.RulesMode))
	}
	if strings.TrimSpace(r.GroupMode) == "" {
		r.GroupMode = "simple"
	} else {
		r.GroupMode = strings.ToLower(strings.TrimSpace(r.GroupMode))
	}
	if !r.DNS.EnableSet {
		r.DNS.Enable = true
	}
	if len(r.DNS.Nameservers) == 0 {
		r.DNS.Nameservers = []string{"223.5.5.5", "119.29.29.29"}
	}
	if r.DNS.Fallback == nil {
		r.DNS.Fallback = []string{}
	}
	if r.RulesCacheTTL == 0 {
		r.RulesCacheTTL = Duration(24 * time.Hour)
	}
}

func (c *Config) Location() (*time.Location, error) {
	return time.LoadLocation(c.Server.Timezone)
}

// ResolvePath resolves a possibly relative path against data.dir.
func (c *Config) ResolvePath(p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(c.Data.Dir, p)
}

// GeoDatabasePath returns the MMDB path the geo manager should open. An
// explicit geo.database is used as given; otherwise the default file under
// data.dir is returned.
func (c *Config) GeoDatabasePath() string {
	if c.Geo.Database != "" {
		return c.Geo.Database
	}
	return c.GeoDefaultDatabasePath()
}

// GeoDefaultDatabasePath returns <data.dir>/geo/dbip-country-lite.mmdb.
func (c *Config) GeoDefaultDatabasePath() string {
	return filepath.Join(c.Data.Dir, "geo", DefaultGeoDatabaseName)
}

// PublicURL joins a path to the configured public URL.
func (c *Config) PublicURL(path string) string {
	base := c.Server.PublicURL
	if base == "" {
		return path
	}
	if path == "" || path == "/" {
		return base + "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return base + path
}
