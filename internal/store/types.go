package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
)

// StorageRef is the self-describing object reference stored in
// contains bucket, endpoint, region or credential information.
type StorageRef struct {
	Backend     string `json:"backend"`
	Key         string `json:"key"`
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size"`
	ContentType string `json:"content_type,omitempty"`
}

// IsZero reports whether the reference carries no location at all.
func (r StorageRef) IsZero() bool {
	return r.Backend == "" && r.Key == "" && r.SHA256 == ""
}

// §2. It is applied to references this build writes, not to legacy rows read
// from a v0.9 database.
func (r StorageRef) Validate() error {
	switch r.Backend {
	case "local", "s3":
	default:
		return fmt.Errorf("storage_ref.backend %q is invalid", r.Backend)
	}
	if !validStorageSHA256(r.SHA256) {
		return fmt.Errorf("storage_ref.sha256 %q is not 64 lowercase hex characters", r.SHA256)
	}
	if r.Size < 0 {
		return fmt.Errorf("storage_ref.size %d is negative", r.Size)
	}
	if err := validateStorageRefKey(r.Backend, r.Key); err != nil {
		return err
	}
	if _, name := splitStorageKey(r.Key); name != r.SHA256 {
		return fmt.Errorf("storage_ref.key %q does not end with sha256 %q", r.Key, r.SHA256)
	}
	return nil
}

func validStorageSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func validateStorageRefKey(backend, key string) error {
	switch {
	case key == "":
		return errors.New("storage_ref.key is empty")
	case strings.Contains(key, `\`):
		return fmt.Errorf("storage_ref.key %q contains a backslash", key)
	case strings.Contains(key, ".."):
		return fmt.Errorf("storage_ref.key %q contains ..", key)
	case path.IsAbs(key):
		return fmt.Errorf("storage_ref.key %q is absolute", key)
	case path.Clean(key) != key:
		return fmt.Errorf("storage_ref.key %q is not normalized", key)
	}
	class, name := splitStorageKey(key)
	if class == "" {
		return fmt.Errorf("storage_ref.key %q must contain artifacts/ or audit-details/", key)
	}
	if path.Base(name) != name || name == "" {
		return fmt.Errorf("storage_ref.key %q must have exactly one object level", key)
	}
	if backend == "local" && strings.Contains(key, "/") && class+"/"+name != key {
		return fmt.Errorf("storage_ref.key %q must be relative to the data directory", key)
	}
	return nil
}

// splitStorageKey returns the object class (artifacts or audit-details) and
// basename from a key such as "artifacts/<sha>" or "jms2c/artifacts/<sha>".
func splitStorageKey(key string) (class, name string) {
	clean := path.Clean(strings.TrimPrefix(key, "/"))
	parts := strings.Split(clean, "/")
	if len(parts) < 2 {
		return "", ""
	}
	name = parts[len(parts)-1]
	switch parts[len(parts)-2] {
	case "artifacts", "audit-details":
		return parts[len(parts)-2], name
	}
	return "", ""
}

// ParseStorageRef decodes one storage_ref JSON value. A syntactically invalid
// value returns an error; callers then fall back to the legacy
// storage_key/storage_backend columns.
func ParseStorageRef(raw string) (*StorageRef, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("storage_ref is empty")
	}
	var ref StorageRef
	if err := json.Unmarshal([]byte(raw), &ref); err != nil {
		return nil, fmt.Errorf("storage_ref is not valid JSON: %w", err)
	}
	if ref.Backend == "" || ref.Key == "" {
		return nil, errors.New("storage_ref is incomplete")
	}
	return &ref, nil
}

// Marshal encodes the reference for the storage_ref column.
func (r *StorageRef) Marshal() (string, error) {
	if r == nil {
		return "", nil
	}
	data, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

type User struct {
	ID                    int64
	Email                 string
	Name                  string
	PasswordHash          string
	Role                  string
	Status                string
	EmailVerifiedAt       *int64
	LinkVersion           int
	UserEnabled           bool
	AdminBlocked          bool
	LinkExpiresAt         *int64
	LastRotatedAt         *int64
	LastExpiryReminderAt  *int64
	LastExpiryReminderFor *int64
	NotifyUpdates         bool
	NotifyExpiry          bool
	CreatedAt             int64
	UpdatedAt             int64
	LastLoginAt           *int64
	DisabledAt            *int64
	DeletedAt             *int64
	// DeletedFromStatus is the status an account had before a soft delete.
	// It is NULL for rows deleted before the v0.7 lifecycle migration.
	DeletedFromStatus *string
	// RestoredAt is the last time a deleted account was restored.
	RestoredAt *int64
}

type UserListRow struct {
	User
	DownloadCount  int
	LastDownloadAt *int64
}

func (u *User) IsActive() bool {
	return u != nil && u.Status == "active" && u.DeletedAt == nil
}

func (u *User) IsAdmin() bool { return u != nil && u.Role == "admin" }

// LinkStatus returns one of ok, off, blocked, expired, account.
func (u *User) LinkStatus(now int64) string {
	switch {
	case u == nil || !u.IsActive():
		return "account"
	case u.AdminBlocked:
		return "blocked"
	case !u.UserEnabled:
		return "off"
	case u.LinkExpiresAt != nil && *u.LinkExpiresAt <= now:
		return "expired"
	default:
		return "ok"
	}
}

func (u *User) LinkValid(now int64) bool { return u.LinkStatus(now) == "ok" }

type Session struct {
	IDHash     []byte
	UserID     int64
	CSRFToken  string
	ExpiresAt  int64
	LastSeenAt int64
	CreatedAt  int64
	IPHash     string
	UserAgent  string
}

type OneTimeToken struct {
	ID         int64
	UserID     int64
	Purpose    string
	TokenHash  []byte
	ExpiresAt  int64
	ConsumedAt *int64
	CreatedAt  int64
}

type Artifact struct {
	ID               int64
	Slug             string
	Filename         string
	ContentType      string
	CurrentVersionID *int64
}

type ArtifactVersion struct {
	ID         int64
	ArtifactID int64
	RunID      *int64
	SHA256     string
	Size       int64
	// StorageKey is the v0.9 object key (a sha256 basename). New writes keep
	// it for rollback compatibility while StorageRef becomes authoritative.
	StorageKey string
	// StorageRef is the R3 content-addressed location. It is nil for rows
	// written before the upgrade until BackfillStorageRefs fills it.
	StorageRef  *StorageRef
	SummaryJSON string
	CreatedAt   int64
}

func (v *ArtifactVersion) Summary() map[string]any {
	if v == nil || v.SummaryJSON == "" {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(v.SummaryJSON), &m); err != nil {
		return nil
	}
	return m
}

func (v *ArtifactVersion) SubscriptionUserinfo() string {
	m := v.Summary()
	if m == nil {
		return ""
	}
	if s, ok := m["subscription_userinfo"].(string); ok {
		return s
	}
	return ""
}

// TrafficResetDay returns the upstream bw_reset_day_of_month captured with the
// traffic snapshot, or zero for versions written before the field existed.
func (v *ArtifactVersion) TrafficResetDay() int {
	m := v.Summary()
	if m == nil {
		return 0
	}
	switch n := m["traffic_reset_day"].(type) {
	case float64:
		day := int(n)
		if day >= 1 && day <= 31 {
			return day
		}
	case int:
		if n >= 1 && n <= 31 {
			return n
		}
	}
	return 0
}

type Run struct {
	ID         int64
	JobName    string
	Trigger    string
	Status     string
	Changed    bool
	CreatedAt  int64
	StartedAt  *int64
	FinishedAt *int64
	Error      string
	Log        string
}

type DownloadEvent struct {
	ID             int64
	UserID         *int64
	ArtifactID     *int64
	ArtifactSlug   string
	VersionID      *int64
	RequestHost    string
	RequestPath    string
	IPHash         string
	IPRaw          string
	IPSource       string
	UserAgent      string
	AcceptLanguage string
	Referer        string
	Method         string
	Protocol       string
	DeviceType     string
	OSName         string
	OSVersion      string
	ClientName     string
	ClientVersion  string
	BrowserName    string
	BrowserVersion string
	RequestID      string
	Reason         string
	Status         int
	Bytes          *int64
	DurationMs     *int64
	ExtraJSON      string
	CreatedAt      int64
}

// DeviceSummary returns a short human-readable device summary such as
// "手机 · Android 14 · Clash 2.0". Empty fields are skipped; when nothing is
// known it returns "未知".
func (d DownloadEvent) DeviceSummary() string {
	parts := make([]string, 0, 3)
	switch strings.ToLower(strings.TrimSpace(d.DeviceType)) {
	case "desktop":
		parts = append(parts, "桌面")
	case "mobile":
		parts = append(parts, "手机")
	case "tablet":
		parts = append(parts, "平板")
	case "bot":
		parts = append(parts, "机器人")
	}
	if os := joinNameVersion(d.OSName, d.OSVersion); os != "" {
		parts = append(parts, os)
	}
	if client := joinNameVersion(d.ClientName, d.ClientVersion); client != "" {
		parts = append(parts, client)
	} else if browser := joinNameVersion(d.BrowserName, d.BrowserVersion); browser != "" {
		parts = append(parts, browser)
	}
	if len(parts) == 0 {
		return "未知"
	}
	return strings.Join(parts, " · ")
}

func joinNameVersion(name, version string) string {
	name = strings.TrimSpace(name)
	version = strings.TrimSpace(version)
	switch {
	case name == "":
		return ""
	case version == "":
		return name
	default:
		return name + " " + version
	}
}

type ArtifactDownloadStat struct {
	ArtifactSlug string
	Count        int
	Bytes        int64
	LastAt       *int64
}

type AuditEvent struct {
	ID         int64
	ActorID    *int64
	ActorRole  string
	Action     string
	TargetType string
	TargetID   string
	DetailJSON string
	IPHash     string
	IPRaw      string
	CreatedAt  int64
}

// AuditLog is one row of the unified audit table (v0.6). It records both sides
// of a request-response plus the business detail of a single audit type.
type AuditLog struct {
	ID         int64
	AuditType  string
	CreatedAt  int64
	RequestID  string
	Source     string
	ActorID    *int64
	ActorRole  string
	ActorName  string
	ActorEmail string
	IP         string
	IPSource   string

	Method             string
	Protocol           string
	Host               string
	Path               string
	Query              string
	RequestContentType string
	RequestBytes       int64

	StatusCode          int
	ResponseContentType string
	ResponseBytes       int64
	DurationMs          int64

	Result string
	Reason string
	Error  string

	TargetType  string
	TargetID    string
	TargetLabel string

	// LinkID attributes a row to one user_links row (v0.8). It is nil for
	// rows that are unrelated to links or whose token signature was invalid.
	LinkID *int64

	UserAgent      string
	Referer        string
	AcceptLanguage string

	DeviceType     string
	OSName         string
	OSVersion      string
	ClientName     string
	ClientVersion  string
	BrowserName    string
	BrowserVersion string

	DetailJSON string
}

// JobSchedule is one administrator cron override. A missing row means the job
// follows jobs[].cron in config.yaml; Enabled=false pauses scheduled triggers
// while keeping Cron for a later resume. Revision is the optimistic concurrency
// version, starting at 1 and incremented by every Upsert of an existing row.
type JobSchedule struct {
	JobName   string
	Enabled   bool
	Cron      string
	Timezone  string
	Revision  int64
	UpdatedBy *int64
	UpdatedAt int64
}

type Email struct {
	ID int64
	// UserID links an outbox row to the account whose action produced it.
	// It is NULL for rows written before v0.7.
	UserID        *int64
	ToEmail       string
	Template      string
	PayloadJSON   string
	DedupeKey     *string
	Status        string
	Attempts      int
	NextAttemptAt int64
	LastError     string
	CreatedAt     int64
	SentAt        *int64
}

// GeoAssignment is one persisted geo naming slot. Active rows are the current
// plan; inactive rows preserve history after a deletion or a country change.
// FirstSeen and LastSeen are Unix seconds.
type GeoAssignment struct {
	ID           int64
	JobName      string
	NodeKey      string
	CountryCode  string
	Seq          int
	DisplayName  string
	OriginalName string
	Active       bool
	FirstSeen    int64
	LastSeen     int64
	DBBuild      int64
	Source       string
}

// GeoOverride is an administrator country override. JobName "*" is a global
// override that applies to every job unless a job-specific row shadows it.
type GeoOverride struct {
	JobName     string
	NodeKey     string
	CountryCode string
	Note        string
	UpdatedAt   int64
}

// GeoCacheEntry is one persisted IP lookup. An empty CountryCode with a
// CheckedAt value records a negative lookup; the TTL decides when to retry.
type GeoCacheEntry struct {
	IP          string
	CountryCode string
	Source      string
	DBBuild     int64
	CheckedAt   int64
}

// GeoDNSEntry is one persisted host resolution. IPs holds every address that
// was considered, SelectedIP the address used for the country lookup and
// LastOKAt (Unix seconds, 0 means never) the last successful resolution.
type GeoDNSEntry struct {
	Host        string
	IPs         []string
	SelectedIP  string
	CountryCode string
	Multi       bool
	ResolvedAt  int64
	LastOKAt    int64
}

type DashboardStats struct {
	TotalUsers     int
	ActiveUsers    int
	InvitedUsers   int
	DisabledUsers  int
	TotalDownloads int64
	FailedEmails   int
}

type UserFilter struct {
	Status string
	Role   string
	Search string
	Limit  int
	Offset int
}

type RunFilter struct {
	JobName string
	Status  string
	Limit   int
	Offset  int
}

type DownloadFilter struct {
	UserID       int64
	ArtifactSlug string
	IP           string
	Client       string
	Reason       string
	DeviceType   string
	OnlyErrors   bool
	Status       *int
	From         *int64
	To           *int64
	Limit        int
	Offset       int
}

type AuditFilter struct {
	ActorID    int64
	Action     string
	TargetType string
	TargetID   string
	Limit      int
	Offset     int
}

// AuditLogFilter selects audit_logs rows. AuditType is an exact match unless
// it ends with "." or "*", which makes it a prefix match (for example
// "download." selects every download type).
type AuditLogFilter struct {
	AuditType  string
	Result     string
	Reason     string
	ActorID    int64
	TargetType string
	TargetID   string
	LinkID     *int64
	RequestID  string
	StatusCode *int
	IP         string
	Source     string
	From       *int64
	To         *int64
	Limit      int
	Offset     int
}

type EmailFilter struct {
	Status string
	Limit  int
	Offset int
}

type DailyCount struct {
	Date  string
	Count int
}
