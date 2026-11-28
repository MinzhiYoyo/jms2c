package audit

// 事件名是数据库中的稳定字符串；旧的 Type* 常量继续保留，
// 新代码统一使用 Event*，避免与 v0.9 的动作名混淆。
const (
	EventAuthLogin              = "auth.login"
	EventAccountPasswordChange  = "account.password_change"
	EventAccountPasswordReset   = "account.password_reset"
	EventAdminUserCreate        = "admin.user_create"
	EventAdminUserDisable       = "admin.user_disable"
	EventAdminUserEnable        = "admin.user_enable"
	EventAdminUserEmailChange   = "admin.user_email_change"
	EventLinkRotate             = "link.rotate"
	EventDownloadSuccess        = "download.success"
	EventDownloadDenied         = "download.denied"
	EventDownloadFailed         = "download.failed"
	EventJobManualRun           = "job.manual_run"
	EventJobScheduleChange      = "job.schedule_change"
	EventJobScheduleApplyFailed = "job.schedule_apply_failed"
	EventJobUpstreamFetch       = "job.upstream_fetch"
	EventJobArtifactPublish     = "job.artifact_publish"
	EventMailFailed             = "mail.failed"
	EventMailResend             = "mail.resend"
	EventMailDelete             = "mail.delete"
	EventMailSuppressionClear   = "mail.suppression_clear"
	EventCLICommand             = "cli.command"
)

// 无同名旧常量的 R3 事件同时提供 Type* 别名，便于 W2/W3 渐进迁移。
const (
	TypeAccountPasswordChange  = EventAccountPasswordChange
	TypeAccountPasswordReset   = EventAccountPasswordReset
	TypeLinkRotate             = EventLinkRotate
	TypeDownloadSuccess        = EventDownloadSuccess
	TypeDownloadFailed         = EventDownloadFailed
	TypeJobManualRun           = EventJobManualRun
	TypeJobScheduleChange      = EventJobScheduleChange
	TypeJobScheduleApplyFailed = EventJobScheduleApplyFailed
	TypeJobUpstreamFetch       = EventJobUpstreamFetch
	TypeJobArtifactPublish     = EventJobArtifactPublish
	TypeMailFailed             = EventMailFailed
	TypeMailResend             = EventMailResend
	TypeMailDelete             = EventMailDelete
	TypeMailSuppressionClear   = EventMailSuppressionClear
	TypeCLICommand             = EventCLICommand
)

// R3 结果值。旧 ResultOK/ResultFailed 继续写入旧事件，新增代码使用 success/failure。
const (
	ResultSuccess = "success"
	ResultFailure = "failure"
	// ResultDenied 已在 types.go 定义（denied），这里不重复声明。
)

// CanonicalResult 把旧的 ok/failed/skipped 映射为 R3 的 success/failure，
// denied 保持不变。用于需要按 R3 口径展示或统计新旧混合数据的场景。
func CanonicalResult(result string) string {
	switch result {
	case ResultOK:
		return ResultSuccess
	case ResultFailed:
		return ResultFailure
	default:
		return result
	}
}
