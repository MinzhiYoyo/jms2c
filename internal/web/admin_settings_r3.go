package web

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"jms2c/internal/audit"
	"jms2c/internal/auth"
	"jms2c/internal/job"
	"jms2c/internal/store"
)

// adminScheduleView is one editable job card on /admin/settings.
type adminScheduleView struct {
	Name        string
	Slug        string
	Filename    string
	Cron        string
	ConfigCron  string
	StoredCron  string
	Timezone    string
	SourceLabel string

	Paused        bool
	ManualOnly    bool
	ConfigInvalid bool

	NextRun      string
	LastRun      string
	LastResult   string
	LastError    string
	LastDuration string

	FormCron string
}

// handleAdminSettingsR3 renders the three-block settings page.
func (s *Server) handleAdminSettingsR3(w http.ResponseWriter, r *http.Request) {
	s.renderAdminSettingsR3(w, r, http.StatusOK, "", "")
}

func (s *Server) renderAdminSettingsR3(w http.ResponseWriter, r *http.Request, status int, errMsg, scheduleError string) {
	s.renderAdminSettingsForm(w, r, status, errMsg, scheduleError, "", "")
}

// renderAdminSettingsForm renders the settings page with an inline cron error
// for one job. The submitted cron is kept in the field so the administrator can
// correct it without retyping.
func (s *Server) renderAdminSettingsForm(w http.ResponseWriter, r *http.Request, status int, errMsg, scheduleError, formJob, formCron string) {
	admin := s.sessionUser(r)
	views := s.adminScheduleViews()
	if formJob != "" {
		for i := range views {
			if views[i].Name == formJob {
				views[i].FormCron = formCron
			}
		}
	}
	s.renderStatus(w, r, "jms_admin_settings.html", status, map[string]any{
		"Title":            "设置",
		"Message":          r.URL.Query().Get("message"),
		"Error":            errMsg,
		"ScheduleError":    scheduleError,
		"ScheduleFormJob":  formJob,
		"ScheduleFormCron": formCron,
		"JobSchedules":     views,
		"ScheduleTimezone": s.scheduleTimezone(nil),
		"NotifyUpdates":    admin != nil && admin.NotifyUpdates,
	})
}

// adminScheduleViews joins the scheduler snapshot with the latest run row.
func (s *Server) adminScheduleViews() []adminScheduleView {
	infos := s.deps.Jobs.ScheduleInfo()
	out := make([]adminScheduleView, 0, len(infos))
	for _, info := range infos {
		def, _ := s.deps.Jobs.Def(info.Name)
		view := adminScheduleView{
			Name:        info.Name,
			Slug:        def.Slug,
			Filename:    def.Filename,
			Cron:        info.Cron,
			ConfigCron:  info.ConfigCron,
			StoredCron:  info.StoredCron,
			Timezone:    info.Timezone,
			SourceLabel: adminScheduleSourceLabel(info),
			Paused:      info.Source == job.ScheduleSourceDB && !info.Enabled,
			ManualOnly:  info.Source == job.ScheduleSourceConfig && info.ConfigCron == "",
			ConfigInvalid: info.Source == job.ScheduleSourceConfig &&
				info.ConfigCron != "" && !info.Enabled,
		}
		if !info.NextRun.IsZero() {
			view.NextRun = info.NextRun.In(s.configLocation()).Format("2006-01-02 15:04")
		}
		view.FormCron = view.StoredCron
		if view.FormCron == "" {
			view.FormCron = view.ConfigCron
		}
		if !info.LastRun.IsZero() {
			view.LastRun = info.LastRun.In(s.configLocation()).Format("2006-01-02 15:04")
			view.LastResult = info.LastResult
		}
		runs, _, err := s.deps.Store.Runs().List(context.Background(), store.RunFilter{JobName: info.Name, Limit: 1})
		if err == nil && len(runs) > 0 {
			run := runs[0]
			view.LastRun = time.Unix(run.CreatedAt, 0).In(s.configLocation()).Format("2006-01-02 15:04")
			view.LastResult = run.Status
			view.LastError = run.Error
			if run.StartedAt != nil && run.FinishedAt != nil && *run.FinishedAt >= *run.StartedAt {
				view.LastDuration = strconv.FormatInt(*run.FinishedAt-*run.StartedAt, 10) + "s"
			}
		}
		out = append(out, view)
	}
	return out
}

func (s *Server) configLocation() *time.Location {
	loc, err := s.deps.Config.Location()
	if err != nil || loc == nil {
		return time.Local
	}
	return loc
}

// handleAdminSettingsPasswordR3 changes the administrator's own password and
// revokes every other session.
func (s *Server) handleAdminSettingsPasswordR3(w http.ResponseWriter, r *http.Request) {
	if !s.csrfValid(r) {
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid form")
		return
	}
	user := s.sessionUser(r)
	current := r.PostFormValue("current_password")
	newPass := r.PostFormValue("new_password")
	confirm := r.PostFormValue("confirm_password")
	deny := func(reason, message string) {
		s.writeAuditEvent(r, user, audit.EventAccountPasswordChange, "user", strconv.FormatInt(user.ID, 10), user.Email,
			audit.ResultDenied, reason, http.StatusBadRequest, nil)
		s.renderAdminSettingsR3(w, r, http.StatusBadRequest, message, "")
	}
	if !s.deps.Auth.Authenticate(user, current) {
		deny("password", "当前密码错误")
		return
	}
	if newPass != confirm {
		deny("confirm_mismatch", "两次输入的新密码不一致")
		return
	}
	if err := auth.ValidatePassword(newPass); err != nil {
		deny("password_policy", err.Error())
		return
	}
	hash, err := s.hasher.Hash(newPass)
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	ctx := r.Context()
	sess, _ := ctx.Value(ctxSession{}).(*store.Session)
	var keep []byte
	if sess != nil {
		keep = sess.IDHash
	}
	err = s.deps.Store.InTx(ctx, func(tx *store.Tx) error {
		if err := tx.Users().SetPassword(ctx, user.ID, hash, false); err != nil {
			return err
		}
		return revokeCredentialsTx(ctx, tx, user.ID, keep)
	})
	if err != nil {
		s.writeAuditEvent(r, user, audit.EventAccountPasswordChange, "user", strconv.FormatInt(user.ID, 10), user.Email,
			audit.ResultFailure, "store_error", http.StatusInternalServerError, nil)
		s.deps.Log.Error("change admin password", slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "密码修改失败，未做任何更改")
		return
	}
	s.writeAuditEvent(r, user, audit.EventAccountPasswordChange, "user", strconv.FormatInt(user.ID, 10), user.Email,
		audit.ResultSuccess, "", http.StatusSeeOther, map[string]any{"sessions_revoked": true})
	s.enqueueSecurityMail(ctx, user.Email, "password_changed", map[string]any{
		"user_name":  user.Name,
		"changed_at": time.Now().Format("2006-01-02 15:04:05"),
	})
	http.Redirect(w, r, "/admin/settings?message="+url.QueryEscape("密码已修改"), http.StatusSeeOther)
}

// handleAdminNotificationsR3 stores the single update-notification switch on
// the administrator's own account.
func (s *Server) handleAdminNotificationsR3(w http.ResponseWriter, r *http.Request) {
	if !s.csrfValid(r) {
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid form")
		return
	}
	user := s.sessionUser(r)
	updates := r.PostFormValue("notify_updates") == "on" || r.PostFormValue("notify_updates") == "1"
	if user.NotifyUpdates == updates {
		http.Redirect(w, r, "/admin/settings?message="+url.QueryEscape("通知设置未变化"), http.StatusSeeOther)
		return
	}
	if err := s.deps.Store.Users().SetNotifications(r.Context(), user.ID, updates, user.NotifyExpiry); err != nil {
		s.deps.Log.Error("save admin notifications", slog.Any("error", err))
		s.renderAdminSettingsR3(w, r, http.StatusInternalServerError, "通知设置保存失败", "")
		return
	}
	http.Redirect(w, r, "/admin/settings?message="+url.QueryEscape("通知设置已保存"), http.StatusSeeOther)
}

// ---------------------------------------------------------------------------
// Job schedule changes
// ---------------------------------------------------------------------------

func (s *Server) handleAdminScheduleR3(w http.ResponseWriter, r *http.Request) {
	if !s.csrfValid(r) {
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid form")
		return
	}
	action := strings.TrimSpace(r.PostFormValue("action"))
	jobName := strings.TrimSpace(r.PostFormValue("job_name"))
	actor := s.sessionUser(r)
	if jobName == "" || !validScheduleAction(action) {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	if _, ok := s.deps.Jobs.Def(jobName); !ok {
		s.writeAuditEvent(r, actor, audit.EventJobScheduleChange, "job", jobName, jobName,
			audit.ResultDenied, "unknown_job", http.StatusNotFound, map[string]any{"action": action})
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	current, err := s.currentJobSchedule(r.Context(), jobName)
	if err != nil {
		s.deps.Log.Error("get job schedule", slog.Any("error", err))
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	switch action {
	case "save":
		s.saveAdminSchedule(w, r, actor, jobName, current)
	case "pause":
		s.pauseAdminSchedule(w, r, actor, jobName, current)
	case "resume":
		s.resumeAdminSchedule(w, r, actor, jobName, current)
	case "reset":
		s.resetAdminSchedule(w, r, actor, jobName, current)
	}
}

func (s *Server) saveAdminSchedule(w http.ResponseWriter, r *http.Request, actor *store.User, jobName string, current *store.JobSchedule) {
	rawCron := r.PostFormValue("cron")
	cron := job.NormalizeCron(rawCron)
	timezone := s.scheduleTimezone(nil)
	if err := job.ValidateCron(rawCron); err != nil {
		s.writeAuditEvent(r, actor, audit.EventJobScheduleChange, "job", jobName, jobName,
			audit.ResultDenied, "invalid_cron", http.StatusUnprocessableEntity, map[string]any{"action": "save"})
		s.renderAdminSettingsForm(w, r, http.StatusUnprocessableEntity, "", "Cron 表达式无效："+err.Error(), jobName, rawCron)
		return
	}
	if current != nil && current.Enabled && job.NormalizeCron(current.Cron) == cron && scheduleTimezoneOf(current, timezone) == timezone {
		// Identical form values are not a change and must not write audit.
		http.Redirect(w, r, "/admin/settings#schedule", http.StatusSeeOther)
		return
	}
	previous := s.r3SchedulePrevious(current, timezone)
	row := &store.JobSchedule{
		JobName:   jobName,
		Cron:      cron,
		Timezone:  timezone,
		Enabled:   true,
		UpdatedBy: scheduleActorID(actor),
	}
	if err := s.deps.Store.Schedules().Upsert(r.Context(), row); err != nil {
		s.deps.Log.Error("save job schedule", slog.Any("error", err))
		s.writeAuditEvent(r, actor, audit.EventJobScheduleChange, "job", jobName, jobName,
			audit.ResultFailure, "db_error", http.StatusInternalServerError, map[string]any{"action": "save"})
		s.renderAdminSettingsR3(w, r, http.StatusInternalServerError, "计划保存失败", "")
		return
	}
	if err := s.deps.Jobs.ApplySchedule(*row); err != nil {
		s.writeAuditEvent(r, actor, audit.EventJobScheduleChange, "job", jobName, jobName,
			audit.ResultFailure, "apply_failed", http.StatusSeeOther, map[string]any{
				"action": "save", "previous": previous, "next": scheduleNext(row),
			})
		s.writeAuditEvent(r, actor, audit.EventJobScheduleApplyFailed, "job", jobName, jobName,
			audit.ResultFailure, "apply_failed", http.StatusSeeOther, map[string]any{
				"action": "save",
			})
		http.Redirect(w, r, "/admin/settings?message="+url.QueryEscape("计划已保存，但进程内调度器更新失败；重启后生效"), http.StatusSeeOther)
		return
	}
	s.writeAuditEvent(r, actor, audit.EventJobScheduleChange, "job", jobName, jobName,
		audit.ResultSuccess, "", http.StatusSeeOther, map[string]any{
			"action": "save", "previous": previous, "next": scheduleNext(row),
		})
	http.Redirect(w, r, "/admin/settings#schedule", http.StatusSeeOther)
}

func (s *Server) pauseAdminSchedule(w http.ResponseWriter, r *http.Request, actor *store.User, jobName string, current *store.JobSchedule) {
	if current != nil && !current.Enabled {
		http.Redirect(w, r, "/admin/settings#schedule", http.StatusSeeOther)
		return
	}
	timezone := s.scheduleTimezone(nil)
	cron := ""
	if current != nil {
		cron = current.Cron
	} else {
		def, _ := s.deps.Jobs.Def(jobName)
		cron = job.NormalizeCron(def.Cron)
	}
	if err := job.ValidateCron(cron); err != nil {
		s.writeAuditEvent(r, actor, audit.EventJobScheduleChange, "job", jobName, jobName,
			audit.ResultDenied, "invalid_cron", http.StatusUnprocessableEntity, map[string]any{"action": "pause"})
		s.renderAdminSettingsForm(w, r, http.StatusUnprocessableEntity, "", "当前没有可暂停的有效 cron", jobName, cron)
		return
	}
	previous := s.r3SchedulePrevious(current, timezone)
	row := &store.JobSchedule{
		JobName:   jobName,
		Cron:      job.NormalizeCron(cron),
		Timezone:  timezone,
		Enabled:   false,
		UpdatedBy: scheduleActorID(actor),
	}
	if err := s.deps.Store.Schedules().Upsert(r.Context(), row); err != nil {
		s.deps.Log.Error("pause job schedule", slog.Any("error", err))
		s.writeAuditEvent(r, actor, audit.EventJobScheduleChange, "job", jobName, jobName,
			audit.ResultFailure, "db_error", http.StatusInternalServerError, map[string]any{"action": "pause"})
		s.renderAdminSettingsR3(w, r, http.StatusInternalServerError, "暂停失败", "")
		return
	}
	if err := s.deps.Jobs.ApplySchedule(*row); err != nil {
		s.writeAuditEvent(r, actor, audit.EventJobScheduleChange, "job", jobName, jobName,
			audit.ResultFailure, "apply_failed", http.StatusSeeOther, map[string]any{
				"action": "pause", "previous": previous, "next": scheduleNext(row),
			})
		s.writeAuditEvent(r, actor, audit.EventJobScheduleApplyFailed, "job", jobName, jobName,
			audit.ResultFailure, "apply_failed", http.StatusSeeOther, map[string]any{"action": "pause"})
		http.Redirect(w, r, "/admin/settings?message="+url.QueryEscape("暂停已保存，但进程内调度器更新失败；重启后生效"), http.StatusSeeOther)
		return
	}
	s.writeAuditEvent(r, actor, audit.EventJobScheduleChange, "job", jobName, jobName,
		audit.ResultSuccess, "", http.StatusSeeOther, map[string]any{
			"action": "pause", "previous": previous, "next": scheduleNext(row),
		})
	http.Redirect(w, r, "/admin/settings#schedule", http.StatusSeeOther)
}

func (s *Server) resumeAdminSchedule(w http.ResponseWriter, r *http.Request, actor *store.User, jobName string, current *store.JobSchedule) {
	if current == nil {
		s.writeAuditEvent(r, actor, audit.EventJobScheduleChange, "job", jobName, jobName,
			audit.ResultDenied, "invalid_state", http.StatusUnprocessableEntity, map[string]any{"action": "resume"})
		s.renderAdminSettingsR3(w, r, http.StatusUnprocessableEntity, "", "当前没有数据库计划可恢复")
		return
	}
	if current.Enabled {
		http.Redirect(w, r, "/admin/settings#schedule", http.StatusSeeOther)
		return
	}
	if err := job.ValidateCron(current.Cron); err != nil {
		s.writeAuditEvent(r, actor, audit.EventJobScheduleChange, "job", jobName, jobName,
			audit.ResultDenied, "invalid_cron", http.StatusUnprocessableEntity, map[string]any{"action": "resume"})
		s.renderAdminSettingsForm(w, r, http.StatusUnprocessableEntity, "", "当前计划中的 cron 无效", jobName, current.Cron)
		return
	}
	timezone := s.scheduleTimezone(nil)
	previous := s.r3SchedulePrevious(current, timezone)
	row := &store.JobSchedule{
		JobName:   jobName,
		Cron:      job.NormalizeCron(current.Cron),
		Timezone:  timezone,
		Enabled:   true,
		UpdatedBy: scheduleActorID(actor),
	}
	if err := s.deps.Store.Schedules().Upsert(r.Context(), row); err != nil {
		s.deps.Log.Error("resume job schedule", slog.Any("error", err))
		s.writeAuditEvent(r, actor, audit.EventJobScheduleChange, "job", jobName, jobName,
			audit.ResultFailure, "db_error", http.StatusInternalServerError, map[string]any{"action": "resume"})
		s.renderAdminSettingsR3(w, r, http.StatusInternalServerError, "恢复失败", "")
		return
	}
	if err := s.deps.Jobs.ApplySchedule(*row); err != nil {
		s.writeAuditEvent(r, actor, audit.EventJobScheduleChange, "job", jobName, jobName,
			audit.ResultFailure, "apply_failed", http.StatusSeeOther, map[string]any{
				"action": "resume", "previous": previous, "next": scheduleNext(row),
			})
		s.writeAuditEvent(r, actor, audit.EventJobScheduleApplyFailed, "job", jobName, jobName,
			audit.ResultFailure, "apply_failed", http.StatusSeeOther, map[string]any{"action": "resume"})
		http.Redirect(w, r, "/admin/settings?message="+url.QueryEscape("恢复已保存，但进程内调度器更新失败；重启后生效"), http.StatusSeeOther)
		return
	}
	s.writeAuditEvent(r, actor, audit.EventJobScheduleChange, "job", jobName, jobName,
		audit.ResultSuccess, "", http.StatusSeeOther, map[string]any{
			"action": "resume", "previous": previous, "next": scheduleNext(row),
		})
	http.Redirect(w, r, "/admin/settings#schedule", http.StatusSeeOther)
}

func (s *Server) resetAdminSchedule(w http.ResponseWriter, r *http.Request, actor *store.User, jobName string, current *store.JobSchedule) {
	if current == nil {
		http.Redirect(w, r, "/admin/settings#schedule", http.StatusSeeOther)
		return
	}
	timezone := s.scheduleTimezone(nil)
	previous := s.r3SchedulePrevious(current, timezone)
	if err := s.deps.Store.Schedules().Delete(r.Context(), jobName); err != nil {
		s.deps.Log.Error("delete job schedule", slog.Any("error", err))
		s.writeAuditEvent(r, actor, audit.EventJobScheduleChange, "job", jobName, jobName,
			audit.ResultFailure, "db_error", http.StatusInternalServerError, map[string]any{"action": "reset"})
		s.renderAdminSettingsR3(w, r, http.StatusInternalServerError, "恢复默认失败", "")
		return
	}
	if err := s.deps.Jobs.ResetSchedule(jobName); err != nil {
		s.writeAuditEvent(r, actor, audit.EventJobScheduleChange, "job", jobName, jobName,
			audit.ResultFailure, "apply_failed", http.StatusSeeOther, map[string]any{
				"action": "reset", "previous": previous,
			})
		s.writeAuditEvent(r, actor, audit.EventJobScheduleApplyFailed, "job", jobName, jobName,
			audit.ResultFailure, "apply_failed", http.StatusSeeOther, map[string]any{"action": "reset"})
		http.Redirect(w, r, "/admin/settings?message="+url.QueryEscape("覆盖行已删除，但进程内调度器更新失败；重启后生效"), http.StatusSeeOther)
		return
	}
	s.writeAuditEvent(r, actor, audit.EventJobScheduleChange, "job", jobName, jobName,
		audit.ResultSuccess, "", http.StatusSeeOther, map[string]any{
			"action": "reset", "previous": previous, "next": map[string]any{"source": job.ScheduleSourceConfig},
		})
	http.Redirect(w, r, "/admin/settings#schedule", http.StatusSeeOther)
}

func (s *Server) r3SchedulePrevious(current *store.JobSchedule, fallbackTimezone string) map[string]any {
	if current == nil {
		return map[string]any{"source": job.ScheduleSourceConfig}
	}
	return map[string]any{
		"cron":     current.Cron,
		"timezone": scheduleTimezoneOf(current, fallbackTimezone),
		"enabled":  boolInt(current.Enabled),
		"source":   job.ScheduleSourceDB,
	}
}

func scheduleNext(row *store.JobSchedule) map[string]any {
	return map[string]any{
		"cron":     row.Cron,
		"timezone": row.Timezone,
		"enabled":  boolInt(row.Enabled),
		"source":   job.ScheduleSourceDB,
	}
}

// handleAdminJobRunR3 starts one manual run. JSON callers always receive 202
// with {run_id,status}; a plain form submission returns to settings.
func (s *Server) handleAdminJobRunR3(w http.ResponseWriter, r *http.Request) {
	if !s.csrfValid(r) {
		s.renderError(w, r, http.StatusForbidden, "CSRF 校验失败")
		return
	}
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	if _, ok := s.deps.Jobs.Def(name); !ok {
		s.renderError(w, r, http.StatusNotFound, "Not Found")
		return
	}
	actor := s.sessionUser(r)
	runID, skipped, err := s.deps.Jobs.StartRun(r.Context(), name, "manual")
	status := "queued"
	if skipped {
		status = "skipped"
	}
	if err != nil {
		s.deps.Log.Error("start manual run", slog.String("job", name), slog.Any("error", err))
		s.writeAuditEvent(r, actor, audit.EventJobManualRun, "job", name, name,
			audit.ResultFailure, "start_failed", http.StatusInternalServerError, nil)
		s.renderError(w, r, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	s.writeAuditEvent(r, actor, audit.EventJobManualRun, "job", name, name,
		audit.ResultSuccess, "", http.StatusAccepted, map[string]any{
			"run_id": runID, "status": status,
		})
	if wantsJSON(r) {
		writeJSON(w, http.StatusAccepted, map[string]any{"run_id": runID, "status": status})
		return
	}
	http.Redirect(w, r, "/admin/settings?message="+url.QueryEscape("任务已提交")+"#schedule", http.StatusSeeOther)
}
