package web

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"jms2c/internal/audit"
	"jms2c/internal/geo"
	"jms2c/internal/store"
)

// the web layer because the v0.7 audit catalog is owned by another package.
const (
	adminAuditGeoOverrideSave = "admin.geo.override_save"
	adminAuditGeoOverrideDel  = "admin.geo.override_delete"
	adminAuditGeoMMDBValidate = "admin.geo.mmdb_validate"
	adminAuditGeoMMDBActivate = "admin.geo.mmdb_activate"
	adminAuditGeoMMDBRollback = "admin.geo.mmdb_rollback"
	adminAuditNamingRenumber  = "admin.naming.renumber"
)

// adminGeoNodeView is one safe assignment row used by the override form.
// It deliberately omits UUIDs, passwords, subscription URLs and raw node text.
type adminGeoNodeView struct {
	NodeKey      string
	NodeKeyShort string
	OriginalName string
	DisplayName  string
	CountryCode  string
	Seq          int
	Source       string
}

// adminGeoOverrideView is one effective override row.
type adminGeoOverrideView struct {
	JobName      string
	Global       bool
	NodeKey      string
	NodeKeyShort string
	CountryCode  string
	Note         string
	UpdatedBy    *int64
	UpdatedAt    int64
}

// adminGeoStatusView is the read-only status card at the top of the Geo block.
type adminGeoStatusView struct {
	Enabled          bool
	NamingEnabled    bool
	Available        bool
	SourceLabel      string
	Filename         string
	DatabaseType     string
	BuildEpoch       int64
	SizeBytes        int64
	OnlineFallback   bool
	Warning          string
	RecentRun        *store.Run
	EmbeddedFallback bool
	GeoLite2         bool
}

// adminGeoMMDBView is the MMDB version section.
type adminGeoMMDBView struct {
	CurrentFile string
	Available   bool
	Active      *store.MMDBVersion
	Versions    []store.MMDBVersion
	Candidates  []geo.MMDBCandidate
	Expired     map[string]bool
	ExpiredAny  bool
	Warnings    []string
}

// adminGeoPreviewView carries a POSTed preview result. It is rendered on the
// settings page and never persisted.
type adminGeoPreviewView struct {
	Result       geo.PreviewResult
	JobName      string
	CountryCode  string
	Search       string
	DraftNode    string
	DraftCountry string
}

// adminGeoPageData is the template model for /admin/settings#geo.
type adminGeoPageData struct {
	Status       adminGeoStatusView
	MMDB         adminGeoMMDBView
	Jobs         []string
	JobFilter    string
	Nodes        []adminGeoNodeView
	Overrides    []adminGeoOverrideView
	Preview      *adminGeoPreviewView
	PreviewLimit int
}

// adminGeoPageData builds the whole Geo block. It only reads local files and
// SQLite; no online lookup or MMDB download is attempted.
func (s *Server) adminGeoPageData(ctx context.Context, jobFilter string) adminGeoPageData {
	jobFilter = strings.TrimSpace(jobFilter)
	data := adminGeoPageData{
		Status:       s.adminGeoStatusData(ctx),
		MMDB:         s.adminGeoMMDBData(ctx),
		Jobs:         s.geoKnownJobs(),
		JobFilter:    jobFilter,
		PreviewLimit: s.geoPreviewLimit(),
	}
	data.Nodes = s.adminGeoNodes(ctx, jobFilter)
	data.Overrides = s.adminGeoOverrides(ctx, jobFilter)
	return data
}

func (s *Server) geoKnownJobs() []string {
	if s.deps.Jobs == nil {
		return nil
	}
	return s.deps.Jobs.JobNames()
}

func (s *Server) geoPreviewLimit() int {
	limit := s.deps.Config.Geo.Admin.PreviewLimit
	if limit <= 0 {
		limit = geo.DefaultPreviewLimit
	}
	if limit > geo.MaxPreviewLimit {
		limit = geo.MaxPreviewLimit
	}
	return limit
}

// adminGeoStatusData prefers the live active MMDB row, then data/geo/current,
// then the default file, then the embedded database. Only basenames reach the
// page; absolute configuration paths are never rendered.
func (s *Server) adminGeoStatusData(ctx context.Context) adminGeoStatusView {
	cfg := s.deps.Config
	view := adminGeoStatusView{
		Enabled:        cfg.Geo.Enabled,
		NamingEnabled:  cfg.Geo.Naming.Enabled,
		OnlineFallback: cfg.Geo.AllowOnlineFallback,
	}
	if !cfg.Geo.Enabled {
		view.Warning = "Geo 已在配置中关闭；不会加载数据库，命名保持上游原名。"
		return view
	}

	if s.geoMMDB != nil {
		if status, err := s.geoMMDB.Status(ctx); err == nil && status.Active != nil {
			view.Available = true
			view.SourceLabel = "MMDB 版本"
			view.Filename = status.Active.Filename
			view.DatabaseType = status.Active.DatabaseType
			view.BuildEpoch = status.Active.BuildEpoch
			view.SizeBytes = status.Active.SizeBytes
		}
	}

	filename, size, source, found := s.geoSourceFile()
	if found {
		view.Available = true
		if view.Filename == "" {
			view.Filename = filename
		}
		if view.SizeBytes <= 0 {
			view.SizeBytes = size
		}
		view.SourceLabel = source
	}

	meta := s.deps.GeoMeta
	if s.deps.GeoService != nil {
		if live := s.deps.GeoService.Metadata(); live.DatabaseType != "" {
			meta = live
		}
	}
	if view.DatabaseType == "" && meta.DatabaseType != "" {
		view.DatabaseType = meta.DatabaseType
		view.BuildEpoch = meta.BuildEpoch
	}
	if view.DatabaseType == "" {
		if opened, err := s.openGeoSourceForMetadata(); err == nil && opened != nil {
			meta = opened.Metadata()
			_ = opened.Close()
			view.DatabaseType = meta.DatabaseType
			view.BuildEpoch = meta.BuildEpoch
		}
	}
	if view.DatabaseType == "" && geoEmbeddedAvailable() {
		if embedded, err := geoEmbeddedMetadata(); err == nil {
			view.DatabaseType = embedded.DatabaseType
			view.BuildEpoch = embedded.BuildEpoch
		}
	}
	if !found && view.SourceLabel == "" && geoEmbeddedAvailable() {
		view.Available = true
		view.SourceLabel = "内置"
		view.EmbeddedFallback = true
	}
	if s.deps.GeoService != nil {
		view.Available = true
	}
	view.GeoLite2 = strings.HasPrefix(strings.ToLower(view.DatabaseType), "geolite2")
	if !view.Available {
		view.SourceLabel = "未加载"
		view.Warning = "Geo 已开启但没有可用数据库；命名跳过，保持上游原名。"
	}

	if view.BuildEpoch > 0 && cfg.Geo.MaxStaleness.Duration() > 0 {
		age := time.Since(time.Unix(view.BuildEpoch, 0))
		if age > cfg.Geo.MaxStaleness.Duration() {
			message := fmt.Sprintf("MMDB 构建日期早于 %s（已 %s）；按配置 on_stale=%s 处理。",
				time.Unix(view.BuildEpoch, 0).UTC().Format("2006-01-02"),
				age.Truncate(24*time.Hour), geoPolicy(cfg.Geo.OnStale, "warn"))
			if view.Warning == "" {
				view.Warning = message
			} else {
				view.Warning += " " + message
			}
		}
	}
	if cfg.Geo.Naming.Enabled && !view.Available && view.Warning == "" {
		view.Warning = "命名已开启但库不可用；命名跳过，保持上游原名。"
	}

	runs, _, err := s.deps.Store.Runs().List(ctx, store.RunFilter{Limit: 1})
	if err != nil {
		s.deps.Log.Error("list recent runs", slog.Any("error", err))
	} else if len(runs) > 0 {
		view.RecentRun = &runs[0]
	}
	return view
}

func geoPolicy(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	return value
}

// sanitizeGeoMessage removes the configured absolute data directory from
// filesystem errors before they reach a page or audit row.
func (s *Server) sanitizeGeoMessage(message string) string {
	dataDir := strings.TrimSpace(s.deps.Config.Data.Dir)
	if dataDir == "" {
		return message
	}
	clean := filepath.Clean(dataDir)
	message = strings.ReplaceAll(message, clean, "data")
	if abs, err := filepath.Abs(clean); err == nil {
		message = strings.ReplaceAll(message, abs, "data")
	}
	return message
}

func (s *Server) sanitizeGeoError(err error) string {
	if err == nil {
		return ""
	}
	return s.sanitizeGeoMessage(err.Error())
}

// geoSourceFile resolves the first external file exactly like openGeoRuntime:
// an explicit geo.database wins; otherwise data/geo/current, then the default
// file. It returns a basename, never an absolute path.
func (s *Server) geoSourceFile() (filename string, size int64, source string, ok bool) {
	cfg := s.deps.Config
	geoDir := filepath.Join(cfg.Data.Dir, "geo")

	if strings.TrimSpace(cfg.Geo.Database) != "" {
		if info, err := os.Stat(cfg.Geo.Database); err == nil && info.Mode().IsRegular() {
			return filepath.Base(cfg.Geo.Database), info.Size(), "外部文件", true
		}
	} else if name, err := geo.CurrentMMDBFile(geoDir); err == nil {
		if info, err := os.Stat(filepath.Join(geoDir, name)); err == nil && info.Mode().IsRegular() {
			return name, info.Size(), "data/geo/current", true
		}
	}
	if info, err := os.Stat(cfg.GeoDefaultDatabasePath()); err == nil && info.Mode().IsRegular() {
		return filepath.Base(cfg.GeoDefaultDatabasePath()), info.Size(), "data/geo", true
	}
	return "", 0, "", false
}

func (s *Server) openGeoSourceForMetadata() (*geo.MMDB, error) {
	cfg := s.deps.Config
	if strings.TrimSpace(cfg.Geo.Database) != "" {
		if info, err := os.Stat(cfg.Geo.Database); err == nil && info.Mode().IsRegular() {
			return geo.OpenMMDB(cfg.Geo.Database)
		}
	} else if opened, _, err := geo.OpenCurrentMMDB(filepath.Join(cfg.Data.Dir, "geo")); err == nil {
		return opened, nil
	}
	if info, err := os.Stat(cfg.GeoDefaultDatabasePath()); err == nil && info.Mode().IsRegular() {
		return geo.OpenMMDB(cfg.GeoDefaultDatabasePath())
	}
	return nil, os.ErrNotExist
}

func (s *Server) adminGeoMMDBData(ctx context.Context) adminGeoMMDBView {
	view := adminGeoMMDBView{Expired: map[string]bool{}}
	manager := s.geoMMDB
	if manager == nil {
		return view
	}
	status, err := manager.Status(ctx)
	if err != nil {
		s.deps.Log.Error("geo mmdb status", slog.Any("error", err))
		view.Warnings = append(view.Warnings, "读取 MMDB 版本状态失败："+s.sanitizeGeoError(err))
		// The pointer file can be corrupt while geo_mmdb_versions is still
		// readable; keep the version table available for diagnosis and rollback.
		if versions, listErr := s.deps.Store.MMDB().ListMMDBVersions(ctx, ""); listErr == nil {
			view.Versions = versions
		}
		if active, activeErr := s.deps.Store.MMDB().ActiveMMDBVersion(ctx); activeErr == nil {
			view.Active = active
		}
	} else {
		view.CurrentFile = status.CurrentFile
		view.Available = status.Available
		view.Active = status.Active
		view.Versions = status.Versions
		for _, warning := range status.Warnings {
			view.Warnings = append(view.Warnings, s.sanitizeGeoMessage(warning))
		}
	}
	for i := range view.Versions {
		view.Versions[i].ValidationError = s.sanitizeGeoMessage(view.Versions[i].ValidationError)
	}
	candidates, err := manager.ScanCandidates(ctx)
	if err != nil {
		s.deps.Log.Error("scan geo mmdb candidates", slog.Any("error", err))
		view.Warnings = append(view.Warnings, "扫描候选目录失败："+s.sanitizeGeoError(err))
	} else {
		view.Candidates = candidates
	}
	maxStaleness := s.deps.Config.Geo.MaxStaleness.Duration()
	if maxStaleness > 0 {
		now := time.Now()
		for _, version := range view.Versions {
			if version.BuildEpoch > 0 && now.Sub(time.Unix(version.BuildEpoch, 0)) > maxStaleness {
				view.Expired[version.Filename] = true
				view.ExpiredAny = true
			}
		}
	}
	return view
}

func (s *Server) adminGeoNodes(ctx context.Context, jobFilter string) []adminGeoNodeView {
	jobFilter = strings.TrimSpace(jobFilter)
	if jobFilter == "" || jobFilter == "*" {
		return nil
	}
	rows, err := s.deps.Store.GeoAdmin().ListAssignmentDetails(ctx, jobFilter, true)
	if err != nil {
		s.deps.Log.Error("list geo assignments", slog.String("job", jobFilter), slog.Any("error", err))
		return nil
	}
	nodes := make([]adminGeoNodeView, 0, len(rows))
	for _, row := range rows {
		nodes = append(nodes, adminGeoNodeView{
			NodeKey:      row.NodeKey,
			NodeKeyShort: shortNodeKey(row.NodeKey),
			OriginalName: row.OriginalName,
			DisplayName:  row.DisplayName,
			CountryCode:  row.CountryCode,
			Seq:          row.Seq,
			Source:       row.Source,
		})
	}
	return nodes
}

func (s *Server) adminGeoOverrides(ctx context.Context, jobFilter string) []adminGeoOverrideView {
	jobFilter = strings.TrimSpace(jobFilter)
	rows, err := s.deps.Store.GeoAdmin().ListOverrideDetails(ctx, jobFilter)
	if err != nil {
		if !errors.Is(err, geo.ErrJobNotFound) {
			s.deps.Log.Error("list geo overrides", slog.String("job", jobFilter), slog.Any("error", err))
		}
		return nil
	}
	views := make([]adminGeoOverrideView, 0, len(rows))
	for _, row := range rows {
		views = append(views, adminGeoOverrideView{
			JobName:      row.JobName,
			Global:       row.JobName == "*",
			NodeKey:      row.NodeKey,
			NodeKeyShort: shortNodeKey(row.NodeKey),
			CountryCode:  row.CountryCode,
			Note:         row.Note,
			UpdatedBy:    row.UpdatedBy,
			UpdatedAt:    row.UpdatedAt,
		})
	}
	return views
}

func shortNodeKey(nodeKey string) string {
	if len(nodeKey) <= 6 {
		return nodeKey
	}
	return nodeKey[:6]
}

// ---------------------------------------------------------------------------
// POST handlers
// ---------------------------------------------------------------------------

func (s *Server) handleAdminGeoOverrides(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	actor := s.sessionUser(r)
	action := strings.TrimSpace(r.PostFormValue("action"))
	jobName := strings.TrimSpace(r.PostFormValue("job_name"))
	if action != "delete" {
		action = "save"
	}
	auditType := adminAuditGeoOverrideSave
	if action == "delete" {
		auditType = adminAuditGeoOverrideDel
	}
	if !s.csrfValid(r) {
		s.setGeoAudit(r, actor, auditType, "job", jobName, audit.ResultDenied, "csrf", nil)
		s.renderAdminGeoError(w, r, http.StatusForbidden, "CSRF 校验失败", jobName)
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderAdminGeoError(w, r, http.StatusBadRequest, "表单无效", jobName)
		return
	}

	nodeKey := strings.TrimSpace(r.PostFormValue("node_key"))
	if action == "delete" {
		result, err := s.geoAdmin.DeleteOverride(r.Context(), jobName, nodeKey)
		if err != nil {
			s.renderAdminGeoServiceError(w, r, err, jobName, auditType)
			return
		}
		if !result.Found {
			skipRequestAudit(r)
			s.redirect(w, r, "/admin/settings?message="+urlMessage("覆盖不存在，未做修改")+"#geo")
			return
		}
		s.setGeoAudit(r, actor, auditType, "job", jobName, audit.ResultOK, "", map[string]any{
			"node_key":         result.Previous.NodeKey,
			"original_name":    result.OriginalName,
			"previous_country": result.Previous.CountryCode,
			"note":             result.Previous.Note,
			"fallback_country": result.FallbackCountry,
			"fallback_source":  result.FallbackSource,
		})
		s.redirect(w, r, "/admin/settings?message="+urlMessage("覆盖已删除，下一次运行生效")+"#geo")
		return
	}

	result, err := s.geoAdmin.SaveOverride(r.Context(), geo.OverrideInput{
		JobName:     jobName,
		NodeKey:     nodeKey,
		CountryCode: r.PostFormValue("country_code"),
		Note:        r.PostFormValue("note"),
		UpdatedBy:   &actor.ID,
	})
	if err != nil {
		s.renderAdminGeoServiceError(w, r, err, jobName, auditType)
		return
	}
	s.setGeoAudit(r, actor, auditType, "job", jobName, audit.ResultOK, "", map[string]any{
		"node_key":         result.Override.NodeKey,
		"original_name":    result.OriginalName,
		"previous_country": result.PreviousCountry,
		"next_country":     result.Override.CountryCode,
		"note":             result.Override.Note,
		"applied_now":      result.AppliedNow,
	})
	message := "覆盖已保存，下一次运行生效"
	if !result.Created {
		message = "覆盖已更新，下一次运行生效"
	}
	s.redirect(w, r, "/admin/settings?message="+urlMessage(message)+"#geo")
}

func (s *Server) handleAdminGeoPreviewSubmit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	actor := s.sessionUser(r)
	jobName := strings.TrimSpace(r.PostFormValue("job_name"))
	if !s.csrfValid(r) {
		s.setGeoAudit(r, actor, adminAuditNamingPreview, "job", jobName, audit.ResultDenied, "csrf", nil)
		s.renderAdminGeoError(w, r, http.StatusForbidden, "CSRF 校验失败", jobName)
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderAdminGeoError(w, r, http.StatusBadRequest, "表单无效", jobName)
		return
	}

	country := strings.TrimSpace(r.PostFormValue("country_code"))
	search := strings.TrimSpace(r.PostFormValue("search"))
	draftNode := strings.TrimSpace(r.PostFormValue("draft_node_key"))
	draftCountry := strings.TrimSpace(r.PostFormValue("draft_country_code"))
	drafts := make([]geo.DraftOverride, 0, 1)
	if draftNode != "" || draftCountry != "" {
		if draftNode == "" || draftCountry == "" {
			s.renderAdminGeoError(w, r, http.StatusUnprocessableEntity,
				"草稿覆盖需要同时填写节点 key 和国家", jobName)
			return
		}
		drafts = append(drafts, geo.DraftOverride{NodeKey: draftNode, CountryCode: draftCountry})
	}

	result, err := s.geoAdmin.Preview(r.Context(), geo.PreviewInput{
		JobName:     jobName,
		CountryCode: country,
		Search:      search,
		Drafts:      drafts,
		Kind:        geo.PreviewRename,
	})
	if err != nil {
		s.renderAdminGeoServiceError(w, r, err, jobName, adminAuditNamingPreview)
		return
	}
	s.setGeoAudit(r, actor, adminAuditNamingPreview, "job", jobName, audit.ResultOK, "", map[string]any{
		"job_name":       result.Audit.JobName,
		"filters":        result.Audit.Filters,
		"draft_override": result.Audit.DraftOverride,
		"row_count":      result.Audit.RowCount,
		"conflict_count": result.Audit.ConflictCount,
	})

	data := s.adminSettingsData(r.Context(), "", "", nil, jobName)
	geoData, _ := data["GeoAdmin"].(adminGeoPageData)
	geoData.Preview = &adminGeoPreviewView{
		Result:       result,
		JobName:      jobName,
		CountryCode:  country,
		Search:       search,
		DraftNode:    draftNode,
		DraftCountry: draftCountry,
	}
	data["GeoAdmin"] = geoData
	s.renderStatus(w, r, "jms_admin_settings.html", http.StatusOK, data)
}

func (s *Server) handleAdminGeoRenumber(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	actor := s.sessionUser(r)
	jobName := strings.TrimSpace(r.PostFormValue("job_name"))
	if !s.csrfValid(r) {
		s.setGeoAudit(r, actor, adminAuditNamingRenumber, "job", jobName, audit.ResultDenied, "csrf", nil)
		s.renderAdminGeoError(w, r, http.StatusForbidden, "CSRF 校验失败", jobName)
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderAdminGeoError(w, r, http.StatusBadRequest, "表单无效", jobName)
		return
	}
	country := strings.TrimSpace(r.PostFormValue("country_code"))
	result, err := s.geoAdmin.Renumber(r.Context(), geo.RenumberInput{
		JobName:     jobName,
		CountryCode: country,
		ActorID:     &actor.ID,
	})
	if err != nil {
		if errors.Is(err, geo.ErrJobRunning) {
			s.setGeoAudit(r, actor, adminAuditNamingRenumber, "job", jobName, audit.ResultDenied, "job_running", map[string]any{
				"country_code": country,
			})
			s.renderAdminGeoError(w, r, http.StatusConflict,
				"任务正在运行或命名锁被占用；运行结束后再重试重新编号", jobName)
			return
		}
		s.renderAdminGeoServiceError(w, r, err, jobName, adminAuditNamingRenumber)
		return
	}
	s.setGeoAudit(r, actor, adminAuditNamingRenumber, "job", jobName, audit.ResultOK, "", map[string]any{
		"country_code":  country,
		"before_count":  result.BeforeCount,
		"after_count":   result.AfterCount,
		"changed":       result.Changed,
		"aliases_added": result.AliasesAdded,
	})
	message := fmt.Sprintf("重新编号完成：%d 个节点变更、%d 个 alias；下一次运行生成新产物", result.Changed, result.AliasesAdded)
	if !s.deps.Config.Geo.Naming.Enabled {
		message += "（命名未启用，产物不会变化）"
	}
	s.redirect(w, r, "/admin/settings?message="+urlMessage(message)+"#geo")
}

func (s *Server) handleAdminGeoMMDBValidate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	actor := s.sessionUser(r)
	if !s.csrfValid(r) {
		s.setGeoAudit(r, actor, adminAuditGeoMMDBValidate, "geo_mmdb", "", audit.ResultDenied, "csrf", nil)
		s.renderAdminGeoError(w, r, http.StatusForbidden, "CSRF 校验失败", "")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderAdminGeoError(w, r, http.StatusBadRequest, "表单无效", "")
		return
	}
	filename := strings.TrimSpace(r.PostFormValue("filename"))
	result, err := s.geoMMDB.Validate(r.Context(), filename)
	business := map[string]any{
		"filename":      result.Version.Filename,
		"database_type": result.Version.DatabaseType,
		"build_epoch":   result.Version.BuildEpoch,
		"size_bytes":    result.Version.SizeBytes,
		"sha256":        result.Version.SHA256,
	}
	if err != nil {
		business["validation_error"] = s.sanitizeGeoError(err)
		s.setGeoAudit(r, actor, adminAuditGeoMMDBValidate, "geo_mmdb", filename, audit.ResultFailed, "invalid_mmdb", business)
		s.renderAdminGeoError(w, r, geoMMDBErrorStatus(err, result), "MMDB 校验失败："+s.sanitizeGeoError(err), "")
		return
	}
	business["warnings"] = result.Warnings
	s.setGeoAudit(r, actor, adminAuditGeoMMDBValidate, "geo_mmdb", result.Version.Filename, audit.ResultOK, "", business)
	message := fmt.Sprintf("MMDB 校验通过：%s（%s，构建 %s）",
		result.Version.Filename, result.Version.DatabaseType,
		time.Unix(result.Version.BuildEpoch, 0).UTC().Format("2006-01-02"))
	if len(result.Warnings) > 0 {
		message += "；" + strings.Join(result.Warnings, "；")
	}
	s.redirect(w, r, "/admin/settings?message="+urlMessage(message)+"#geo")
}

func (s *Server) handleAdminGeoMMDBActivate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	actor := s.sessionUser(r)
	if !s.csrfValid(r) {
		s.setGeoAudit(r, actor, adminAuditGeoMMDBActivate, "geo_mmdb", "", audit.ResultDenied, "csrf", nil)
		s.renderAdminGeoError(w, r, http.StatusForbidden, "CSRF 校验失败", "")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderAdminGeoError(w, r, http.StatusBadRequest, "表单无效", "")
		return
	}
	filename := strings.TrimSpace(r.PostFormValue("filename"))
	result, err := s.geoMMDB.Activate(r.Context(), filename, &actor.ID)
	if err != nil {
		s.setGeoAudit(r, actor, adminAuditGeoMMDBActivate, "geo_mmdb", filename, audit.ResultFailed, mmdbReason(err), map[string]any{
			"filename": filename,
		})
		s.renderAdminGeoError(w, r, geoMMDBErrorStatus(err, geo.MMDBValidation{}), "MMDB 激活失败："+s.sanitizeGeoError(err), "")
		return
	}
	s.setGeoAudit(r, actor, adminAuditGeoMMDBActivate, "geo_mmdb", result.Filename, audit.ResultOK, "", map[string]any{
		"filename":          result.Filename,
		"previous_filename": result.PreviousFilename,
		"database_type":     result.Version.DatabaseType,
		"build_epoch":       result.Version.BuildEpoch,
		"size_bytes":        result.Version.SizeBytes,
		"sha256":            result.Version.SHA256,
		"warnings":          result.Warnings,
	})
	message := "MMDB 已激活：" + result.Filename + "；新查询立即使用新库"
	if len(result.Warnings) > 0 {
		message += "；" + strings.Join(result.Warnings, "；")
	}
	s.redirect(w, r, "/admin/settings?message="+urlMessage(message)+"#geo")
}

func (s *Server) handleAdminGeoMMDBRollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	actor := s.sessionUser(r)
	if !s.csrfValid(r) {
		s.setGeoAudit(r, actor, adminAuditGeoMMDBRollback, "geo_mmdb", "", audit.ResultDenied, "csrf", nil)
		s.renderAdminGeoError(w, r, http.StatusForbidden, "CSRF 校验失败", "")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderAdminGeoError(w, r, http.StatusBadRequest, "表单无效", "")
		return
	}
	filename := strings.TrimSpace(r.PostFormValue("filename"))
	result, err := s.geoMMDB.Rollback(r.Context(), filename, &actor.ID)
	if err != nil {
		s.setGeoAudit(r, actor, adminAuditGeoMMDBRollback, "geo_mmdb", filename, audit.ResultFailed, mmdbReason(err), map[string]any{
			"filename": filename,
		})
		s.renderAdminGeoError(w, r, geoMMDBErrorStatus(err, geo.MMDBValidation{}), "MMDB 回滚失败："+s.sanitizeGeoError(err), "")
		return
	}
	s.setGeoAudit(r, actor, adminAuditGeoMMDBRollback, "geo_mmdb", result.Filename, audit.ResultOK, "", map[string]any{
		"filename":          result.Filename,
		"previous_filename": result.PreviousFilename,
		"database_type":     result.Version.DatabaseType,
		"build_epoch":       result.Version.BuildEpoch,
		"size_bytes":        result.Version.SizeBytes,
		"sha256":            result.Version.SHA256,
	})
	s.redirect(w, r, "/admin/settings?message="+urlMessage("MMDB 已回滚："+result.Filename)+"#geo")
}

// renderAdminGeoServiceError maps the geo service's typed errors to HTTP status
// codes and renders the settings page with the message.
func (s *Server) renderAdminGeoServiceError(w http.ResponseWriter, r *http.Request, err error, jobName, auditType string) {
	var validation *geo.ValidationError
	switch {
	case errors.Is(err, geo.ErrJobNotFound), errors.Is(err, geo.ErrNodeNotFound),
		errors.Is(err, geo.ErrOverrideNotFound), errors.Is(err, store.ErrNotFound):
		s.setGeoAudit(r, s.sessionUser(r), auditType, "job", jobName, audit.ResultDenied, "not_found", nil)
		s.renderAdminGeoError(w, r, http.StatusNotFound, "任务或节点不存在", jobName)
	case errors.As(err, &validation):
		s.setGeoAudit(r, s.sessionUser(r), auditType, "job", jobName, audit.ResultDenied, "invalid_input", map[string]any{
			"field":   validation.Field,
			"message": validation.Message,
		})
		s.renderAdminGeoError(w, r, http.StatusUnprocessableEntity, validation.Error(), jobName)
	case errors.Is(err, geo.ErrJobRunning):
		s.setGeoAudit(r, s.sessionUser(r), auditType, "job", jobName, audit.ResultDenied, "job_running", nil)
		s.renderAdminGeoError(w, r, http.StatusConflict, "任务正在运行，请稍后重试", jobName)
	default:
		s.deps.Log.Error("geo admin action failed", slog.String("audit_type", auditType), slog.Any("error", err))
		s.setGeoAudit(r, s.sessionUser(r), auditType, "job", jobName, audit.ResultFailed, "internal_error", nil)
		s.renderAdminGeoError(w, r, http.StatusInternalServerError, "操作失败："+s.sanitizeGeoError(err), jobName)
	}
}

func (s *Server) renderAdminGeoError(w http.ResponseWriter, r *http.Request, status int, message, jobFilter string) {
	data := s.adminSettingsData(r.Context(), "", "", nil, jobFilter)
	data["Error"] = message
	s.renderStatus(w, r, "jms_admin_settings.html", status, data)
}

func geoMMDBErrorStatus(err error, result geo.MMDBValidation) int {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return http.StatusNotFound
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, store.ErrMMDBStatus):
		return http.StatusConflict
	case errors.Is(err, geo.ErrInvalidMMDBFilename),
		errors.Is(err, geo.ErrDatabaseTooLarge),
		errors.Is(err, geo.ErrMMDBDecompressLimit),
		errors.Is(err, geo.ErrEmptyMMDB),
		errors.Is(err, geo.ErrUnsupportedDatabase),
		errors.Is(err, geo.ErrInvalidMetadata):
		return http.StatusUnprocessableEntity
	}
	if result.Version.Status == store.MMDBStatusRejected {
		return http.StatusUnprocessableEntity
	}
	return http.StatusInternalServerError
}

func mmdbReason(err error) string {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "missing"
	case errors.Is(err, store.ErrMMDBStatus):
		return "invalid_status"
	case errors.Is(err, geo.ErrInvalidMMDBFilename):
		return "invalid_filename"
	default:
		return "failed"
	}
}

// setGeoAudit writes the Geo/naming business fields onto the request's unified
// audit entry. Callers only pass safe fields: never a node UUID, password,
// subscription URL or raw node text.
func (s *Server) setGeoAudit(r *http.Request, actor *store.User, auditType, targetType, targetID, result, reason string, business map[string]any) {
	entry := audit.EntryFromContext(r.Context())
	if entry == nil {
		return
	}
	if actor != nil {
		entry.SetActor(&actor.ID, actor.Role, actor.Name, actor.Email)
	}
	entry.SetType(auditType).
		SetTarget(targetType, targetID, "").
		SetResult(result)
	if reason != "" {
		entry.SetReason(reason)
	}
	for key, value := range business {
		entry.SetBusiness(key, value)
	}
}

func urlMessage(message string) string {
	return url.QueryEscape(message)
}
