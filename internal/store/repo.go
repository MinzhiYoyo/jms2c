package store

import (
	"context"
	"time"
)

type UserRepo interface {
	Create(ctx context.Context, u *User) error
	GetByID(ctx context.Context, id int64) (*User, error)
	GetByIDAny(ctx context.Context, id int64) (*User, error)
	GetByEmail(ctx context.Context, email string) (*User, error)
	List(ctx context.Context, f UserFilter) ([]User, int, error)
	ListWithStats(ctx context.Context, f UserFilter) ([]UserListRow, int, error)
	SetEmail(ctx context.Context, id int64, email string) error
	SetName(ctx context.Context, id int64, name string) error
	SetRole(ctx context.Context, id int64, role string) error
	SetPassword(ctx context.Context, id int64, hash string, activate bool) error
	SetStatus(ctx context.Context, id int64, status string, disabledAt ...*int64) error
	TouchLogin(ctx context.Context, id int64) error
	SetNotifications(ctx context.Context, id int64, updates, expiry bool) error
	SetLinkVersion(ctx context.Context, id int64, v int, rotatedAt *int64) error
	SetUserEnabled(ctx context.Context, id int64, enabled bool) error
	SetAdminBlocked(ctx context.Context, id int64, blocked bool) error
	SetLinkBlocked(ctx context.Context, id int64, blocked bool) error
	SetLinkExpiry(ctx context.Context, id int64, at *int64) error
	SetLastExpiryReminder(ctx context.Context, id int64, at, forVal int64) error
	SoftDelete(ctx context.Context, id int64) error
	DeleteSoft(ctx context.Context, id int64, fromStatus string) error
	Restore(ctx context.Context, id int64, status string, disabledAt *int64) error
	ListDeleted(ctx context.Context, f UserFilter) ([]User, int, error)
	CountActiveAdmins(ctx context.Context, excludeID int64) (int, error)
	CountByStatus(ctx context.Context) (map[string]int, error)
	ListNotifyUpdates(ctx context.Context) ([]User, error)
	ListAdmins(ctx context.Context) ([]User, error)
	ListExpiring(ctx context.Context, before int64) ([]User, error)

	EnsureAdmin(ctx context.Context, email, passwordHash string) (created bool, err error)
	GetAdmin(ctx context.Context) (*User, error)
	CountRegularUsers(ctx context.Context) (int, error)
	CreateRegularUser(ctx context.Context, email, name, passwordHash string) (User, error)
	ListRegularUsers(ctx context.Context) ([]User, error)
	SetPasswordHash(ctx context.Context, id int64, hash string) error
	RotateLinkVersion(ctx context.Context, id int64) error
}

type SessionRepo interface {
	Create(ctx context.Context, s *Session) error
	Get(ctx context.Context, idHash []byte) (*Session, error)
	Touch(ctx context.Context, idHash []byte, lastSeenAt int64) error
	Delete(ctx context.Context, idHash []byte) error
	DeleteByUser(ctx context.Context, userID int64, keepIDHash []byte) error
	// DeleteByUserID 是 R3 的简化别名，吊销该用户全部会话。
	DeleteByUserID(ctx context.Context, userID int64) error
	DeleteExpired(ctx context.Context, idleCutoff, now int64) error
}

type TokenRepo interface {
	Create(ctx context.Context, t *OneTimeToken) error
	GetByHash(ctx context.Context, hash []byte) (*OneTimeToken, error)
	Consume(ctx context.Context, hash []byte) (userID int64, purpose string, err error)
	InvalidateUserPurpose(ctx context.Context, userID int64, purpose string) error
	DeleteExpired(ctx context.Context, now int64) error
}

type ArtifactRepo interface {
	Upsert(ctx context.Context, a *Artifact) (*Artifact, error)
	GetBySlug(ctx context.Context, slug string) (*Artifact, error)
	GetByID(ctx context.Context, id int64) (*Artifact, error)
	List(ctx context.Context) ([]Artifact, error)
	CurrentVersion(ctx context.Context, artifactID int64) (*ArtifactVersion, error)
	VersionByID(ctx context.Context, id int64) (*ArtifactVersion, error)
	VersionByHash(ctx context.Context, artifactID int64, sha256 string) (*ArtifactVersion, error)
	VersionsByRun(ctx context.Context, runID int64) ([]ArtifactVersion, error)
	ListVersions(ctx context.Context, artifactID int64) ([]ArtifactVersion, error)
	CreateVersion(ctx context.Context, v *ArtifactVersion) (int64, error)
	UpdateVersionSummary(ctx context.Context, versionID int64, summaryJSON string) error
	SetCurrent(ctx context.Context, artifactID, versionID int64) error
}

type RunRepo interface {
	Create(ctx context.Context, r *Run) (int64, error)
	SetRunning(ctx context.Context, id int64, startedAt int64) error
	Finish(ctx context.Context, id int64, status string, changed bool, finishedAt int64, errMsg, logText string) error
	Get(ctx context.Context, id int64) (*Run, error)
	List(ctx context.Context, f RunFilter) ([]Run, int, error)
	HasActive(ctx context.Context, jobName string) (bool, error)
	MarkInterrupted(ctx context.Context) error
	Recent(ctx context.Context, limit int) ([]Run, error)
	Count(ctx context.Context, status string) (int, error)
}

type DownloadRepo interface {
	Insert(ctx context.Context, d *DownloadEvent) error
	List(ctx context.Context, f DownloadFilter) ([]DownloadEvent, int, error)
	ListByUser(ctx context.Context, userID int64, limit, offset int) ([]DownloadEvent, int, error)
	CountByUser(ctx context.Context, userID int64) (count int, bytes int64, err error)
	CountAll(ctx context.Context) (int, error)
	CountSince(ctx context.Context, userID *int64, since int64) (int, error)
	CountErrorsSince(ctx context.Context, since int64) (int, error)
	ArtifactStats(ctx context.Context, userID *int64) ([]ArtifactDownloadStat, error)
	DailyCounts(ctx context.Context, userID *int64, since int64, loc *time.Location) ([]DailyCount, error)
	DeleteOld(ctx context.Context, before int64) error
}

type AuditRepo interface {
	Insert(ctx context.Context, a *AuditEvent) error
	List(ctx context.Context, f AuditFilter) ([]AuditEvent, int, error)
	ListForTarget(ctx context.Context, targetType, targetID string, limit, offset int) ([]AuditEvent, int, error)
	DeleteOld(ctx context.Context, before int64) error
}

type AuditLogRepo interface {
	Create(ctx context.Context, l *AuditLog) (int64, error)
	Get(ctx context.Context, id int64) (*AuditLog, error)
	List(ctx context.Context, f AuditLogFilter) ([]AuditLog, int, error)
	Count(ctx context.Context, f AuditLogFilter) (int, error)
	DeleteBefore(ctx context.Context, types []string, before int64) (int64, error)
}

// GeoRepo persists geo naming assignments, sequence counters, lookup caches
// and administrator overrides. All times are Unix seconds.
type GeoRepo interface {
	// ListActive returns the current rows ordered by country and sequence.
	ListActive(ctx context.Context, jobName string) ([]GeoAssignment, error)
	// ListHistory returns active and inactive rows for a job.
	ListHistory(ctx context.Context, jobName string) ([]GeoAssignment, error)
	// ReplacePlan deactivates the current active rows and upserts the supplied
	// plan in one transaction. Rows with Active=false are stored as history and
	// never reactivated; rows absent from the plan stay inactive.
	ReplacePlan(ctx context.Context, jobName string, assignments []GeoAssignment) error

	// NextSeq returns the persisted next sequence for a country, or 1 when no
	// counter exists. It does not increment; callers persist the next value.
	NextSeq(ctx context.Context, jobName, countryCode string) (int, error)
	SetNextSeq(ctx context.Context, jobName, countryCode string, next int) error

	GetCache(ctx context.Context, ip string) (*GeoCacheEntry, error)
	SetCache(ctx context.Context, entry GeoCacheEntry) error

	GetDNSCache(ctx context.Context, host string) (*GeoDNSEntry, error)
	SetDNSCache(ctx context.Context, entry GeoDNSEntry) error
	DeleteDNSCache(ctx context.Context, host string) error

	ListOverrides(ctx context.Context, jobName string) ([]GeoOverride, error)
	SaveOverride(ctx context.Context, override GeoOverride) error
	DeleteOverride(ctx context.Context, jobName, nodeKey string) error
}

// ScheduleRepo persists explicit cron overrides for configured jobs.
type ScheduleRepo interface {
	// Get returns one override, or ErrNotFound when the job follows config.
	Get(ctx context.Context, jobName string) (*JobSchedule, error)
	// List returns every override ordered by job name, including orphan rows.
	List(ctx context.Context) ([]JobSchedule, error)
	// Upsert inserts or updates one override. Inserting stores revision 1;
	// updating increments the stored revision by one. The resulting revision is
	// written back to s.Revision.
	Upsert(ctx context.Context, s *JobSchedule) error
	// Delete removes one override. Deleting a missing row is not an error.
	Delete(ctx context.Context, jobName string) error
}

type EmailRepo interface {
	Enqueue(ctx context.Context, e *Email) error
	Get(ctx context.Context, id int64) (*Email, error)
	Delete(ctx context.Context, id int64) error
	Claim(ctx context.Context, id int64) error
	ClaimNext(ctx context.Context, now int64) (*Email, error)
	MarkSent(ctx context.Context, id int64, sentAt int64) error
	MarkRetry(ctx context.Context, id int64, nextAttemptAt int64, attempts int, lastError string) error
	MarkFailed(ctx context.Context, id int64, attempts int, lastError string) error
	Defer(ctx context.Context, id int64, nextAttemptAt int64) error
	Retry(ctx context.Context, id int64, nextAttemptAt int64) error
	List(ctx context.Context, f EmailFilter) ([]Email, int, error)
	CountFailed(ctx context.Context) (int, error)
	CountSentLastHour(ctx context.Context, toEmail string, since int64) (int, error)
	ResetSending(ctx context.Context, before int64) error
	DeleteOld(ctx context.Context, before int64) error

	// SetUserID links an existing outbox row to the account that caused it.
	SetUserID(ctx context.Context, id, userID int64) error
	// DeleteUnsentByUser removes that account's unsent rows for the given
	// templates. Sent history is always kept. An empty template list means
	// every template.
	DeleteUnsentByUser(ctx context.Context, userID int64, templates []string) (int64, error)
	// DeleteUnsentByEmail is the fallback for rows written before v0.7 that
	// have user_id NULL. It is limited to the target email and the given
	// templates.
	DeleteUnsentByEmail(ctx context.Context, email string, templates []string) (int64, error)
}
