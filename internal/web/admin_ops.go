package web

import (
	"context"
	"time"

	"jms2c/internal/quota"
	"jms2c/internal/store"
)

const storageHealthCacheTTL = 30 * time.Second

// adminStorageView is the read-only storage block on the settings page. It
// never carries credential values or credential source names.
type adminStorageView struct {
	Backend      string
	Fallback     string
	IsS3         bool
	Endpoint     string
	Bucket       string
	Prefix       string
	PathStyle    bool
	CacheEnabled bool
	CacheBytes   int64
	CacheMax     int64
	CacheTTL     string
	Health       string
	HealthTone   string
	CheckedAt    string
}

// adminMetricsView is the read-only metrics block on the settings page.
type adminMetricsView struct {
	Enabled     bool
	Mode        string
	Path        string
	Listen      string
	AllowCount  int
	LastScrape  int64
	ScrapeKnown bool
}

// adminQuotaView is the read-only quota block on the settings page.
type adminQuotaView struct {
	Enabled        bool
	DailyCount     int64
	DailyBytes     int64
	LinkDailyCount int64
	LinkDailyBytes int64
	Timezone       string
	ExemptAdmins   bool
}

func (s *Server) adminStorageView(ctx context.Context) adminStorageView {
	cfg := s.deps.Config.Storage
	view := adminStorageView{
		Backend:   cfg.Type,
		Fallback:  cfg.ReadFallback,
		IsS3:      cfg.Type == "s3",
		Endpoint:  cfg.S3.Endpoint,
		Bucket:    cfg.S3.Bucket,
		Prefix:    cfg.S3.Prefix,
		PathStyle: cfg.S3.PathStyle,
		CacheMax:  cfg.Cache.MaxBytes,
		CacheTTL:  cfg.Cache.TTL.Duration().String(),
	}
	if s.deps.Artifacts != nil {
		if name := s.deps.Artifacts.BackendName(); name != "" {
			view.Backend = name
			view.IsS3 = view.IsS3 || name == "s3"
		}
	}
	if view.Backend == "" {
		view.Backend = "local"
	}
	if view.Fallback == "" {
		view.Fallback = "none"
	}
	if s.deps.Artifacts != nil {
		if cache := s.deps.Artifacts.Cache(); cache != nil && cache.Enabled() {
			view.CacheEnabled = true
			if size, err := cache.SizeBytes(); err == nil {
				view.CacheBytes = size
			}
		}
	}
	view.Health, view.HealthTone, view.CheckedAt = s.storageHealth(ctx)
	return view
}

// storageHealth caches the backend probe for 30 seconds. A remote S3 HEAD must
// not run on every settings render.
func (s *Server) storageHealth(ctx context.Context) (string, string, string) {
	s.storageMu.Lock()
	if !s.storageChecked.IsZero() && time.Since(s.storageChecked) < storageHealthCacheTTL {
		health, tone, at := s.storageHealthValue, storageHealthTone(s.storageHealthValue), s.storageHealthAt
		s.storageMu.Unlock()
		return health, tone, at
	}
	s.storageMu.Unlock()

	health := "unknown"
	if s.deps.Artifacts != nil {
		probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := s.deps.Artifacts.Health(probeCtx)
		cancel()
		if err != nil {
			health = "unavailable"
			s.deps.Log.Warn("artifact storage health", "error", err.Error())
		} else {
			health = "ok"
		}
	}

	s.storageMu.Lock()
	s.storageChecked = time.Now()
	s.storageHealthValue = health
	s.storageHealthAt = time.Now().Format("2006-01-02 15:04:05")
	health, at := s.storageHealthValue, s.storageHealthAt
	s.storageMu.Unlock()
	return health, storageHealthTone(health), at
}

func storageHealthTone(health string) string {
	switch health {
	case "ok":
		return "success"
	case "unavailable":
		return "danger"
	default:
		return "neutral"
	}
}

func (s *Server) adminMetricsView() adminMetricsView {
	cfg := s.deps.Config.Metrics
	view := adminMetricsView{
		Enabled:    cfg.Enabled && s.deps.Metrics != nil && s.deps.Metrics.Enabled(),
		Mode:       s.metricsMode(),
		Path:       s.metricsPath(),
		Listen:     cfg.Listen,
		AllowCount: len(cfg.AllowCIDRs),
	}
	if view.Listen == "" {
		view.Listen = "127.0.0.1:9090"
	}
	if s.metricsStatus != nil {
		view.LastScrape = s.metricsStatus.Last()
		view.ScrapeKnown = view.LastScrape > 0
	}
	return view
}

func (s *Server) adminQuotaView() adminQuotaView {
	cfg := s.deps.Config.Download.Quota
	view := adminQuotaView{
		Enabled:        cfg.DailyCount > 0 || cfg.DailyBytes > 0 || cfg.LinkDailyCount > 0 || cfg.LinkDailyBytes > 0,
		DailyCount:     int64(cfg.DailyCount),
		DailyBytes:     cfg.DailyBytes,
		LinkDailyCount: int64(cfg.LinkDailyCount),
		LinkDailyBytes: cfg.LinkDailyBytes,
		Timezone:       cfg.Timezone,
		ExemptAdmins:   cfg.ExemptAdmins,
	}
	if s.deps.Quota != nil {
		effective := s.deps.Quota.Config()
		view.Enabled = s.deps.Quota.Enabled()
		view.DailyCount = effective.DailyCount
		view.DailyBytes = effective.DailyBytes
		view.LinkDailyCount = effective.LinkDailyCount
		view.LinkDailyBytes = effective.LinkDailyBytes
		view.Timezone = effective.Timezone
		view.ExemptAdmins = effective.ExemptAdmins
	}
	if view.Timezone == "" {
		view.Timezone = s.deps.Config.Server.Timezone
	}
	if view.Timezone == "" {
		view.Timezone = quota.DefaultTimezone
	}
	return view
}

// adminUserQuotaData adds the read-only "today" usage block to the user actions
// page. quota.Today reads the primary key row; the page never edits limits.
func (s *Server) adminUserQuotaData(ctx context.Context, user *store.User) map[string]any {
	data := map[string]any{
		"QuotaEnabled": s.deps.Quota != nil && s.deps.Quota.Enabled(),
		"QuotaUser":    user,
	}
	if s.deps.Quota == nil {
		return data
	}
	data["QuotaExempt"] = s.deps.Quota.AdminExempt(user)
	data["QuotaDay"] = s.deps.Quota.Day(time.Now())
	data["QuotaLimits"] = s.deps.Quota.Config()
	if !s.deps.Quota.Enabled() {
		return data
	}
	usage, err := s.deps.Quota.Today(ctx, user.ID, 0)
	if err != nil {
		s.deps.Log.Error("load user download quota usage", "user_id", user.ID, "error", err.Error())
		data["QuotaError"] = true
		return data
	}
	data["QuotaUsage"] = usage
	return data
}
