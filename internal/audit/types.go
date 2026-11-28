package audit

// strings in the database; keeping them here gives handlers a single,
// reviewable vocabulary and avoids typo-driven query mismatches.
const (
	TypeAuthLogin                = "auth.login"
	TypeAuthLoginFailed          = "auth.login_failed"
	TypeAuthLogout               = "auth.logout"
	TypeAuthPasswordChange       = "auth.password.change"
	TypeAuthPasswordResetRequest = "auth.password.reset_request"
	TypeAuthPasswordReset        = "auth.password.reset"
	TypeAuthPasswordResetFailed  = "auth.password.reset_failed"
	TypeAuthInviteAccept         = "auth.invite.accept"
	TypeAuthInviteAcceptFailed   = "auth.invite.accept_failed"

	TypeAuth2FAChallenge          = "auth.2fa.challenge"
	TypeAuth2FASuccess            = "auth.2fa.success"
	TypeAuth2FAFailed             = "auth.2fa.failed"
	TypeAuth2FAEnabled            = "auth.2fa.enabled"
	TypeAuth2FADisabled           = "auth.2fa.disabled"
	TypeAuth2FARecoveryUsed       = "auth.2fa.recovery_used"
	TypeAuth2FARecoveryRegenerate = "auth.2fa.recovery_regenerate"

	TypeAuthOIDCStart   = "auth.oidc.start"
	TypeAuthOIDCSuccess = "auth.oidc.success"
	TypeAuthOIDCDenied  = "auth.oidc.denied"
	TypeAuthOIDCFailed  = "auth.oidc.failed"
	TypeAuthOIDCBind    = "auth.oidc.bind"
	TypeAuthOIDCUnbind  = "auth.oidc.unbind"

	TypeAccountLinkCreate          = "account.link.create"
	TypeAccountLinkRename          = "account.link.rename"
	TypeAccountLinkRotate          = "account.link.rotate"
	TypeAccountLinkExpirySet       = "account.link.expiry_set"
	TypeAccountLinkToggle          = "account.link.toggle"
	TypeAccountNotificationsChange = "account.notifications.change"

	TypeAdminDashboardView = "admin.dashboard.view"
	TypeAdminAuditView     = "admin.audit.view"
	TypeAdminAuditExport   = "admin.audit.export"
	TypeAdminSettingsView  = "admin.settings.view"
	TypeAdminUserView      = "admin.user.view"

	TypeAdminUserCreate              = "admin.user.create"
	TypeAdminUserDisable             = "admin.user.disable"
	TypeAdminUserEnable              = "admin.user.enable"
	TypeAdminUserDelete              = "admin.user.delete"
	TypeAdminUserRestore             = "admin.user.restore"
	TypeAdminUserInviteResend        = "admin.user.invite_resend"
	TypeAdminUserPasswordResetSend   = "admin.user.password_reset_send"
	TypeAdminUserEmailChange         = "admin.user.email_change"
	TypeAdminUserRoleChange          = "admin.user.role_change"
	TypeAdminUserNotificationsChange = "admin.user.notifications_change"

	TypeAdmin2FAReset   = "admin.2fa.reset"
	TypeAdminOIDCUnbind = "admin.oidc.unbind"

	TypeAdminLinkCreate    = "admin.link.create"
	TypeAdminLinkRename    = "admin.link.rename"
	TypeAdminLinkRotate    = "admin.link.rotate"
	TypeAdminLinkExpirySet = "admin.link.expiry_set"
	TypeAdminLinkToggle    = "admin.link.toggle"
	TypeAdminLinkBlock     = "admin.link.block"
	TypeAdminLinkUnblock   = "admin.link.unblock"

	TypeAdminImpersonateStart  = "admin.impersonate.start"
	TypeAdminImpersonateEnd    = "admin.impersonate.end"
	TypeAdminImpersonateDenied = "admin.impersonate.denied"

	TypeAdminScheduleSave        = "admin.schedule.save"
	TypeAdminSchedulePause       = "admin.schedule.pause"
	TypeAdminScheduleResume      = "admin.schedule.resume"
	TypeAdminScheduleReset       = "admin.schedule.reset"
	TypeAdminScheduleApplyFailed = "admin.schedule.apply_failed"

	TypeDownloadServe  = "download.serve"
	TypeDownloadDenied = "download.denied"

	TypeUpstreamSubscriptionFetch = "upstream.subscription.fetch"
	TypeUpstreamTrafficFetch      = "upstream.traffic.fetch"
	TypeUpstreamRulesFetch        = "upstream.rules.fetch"
	TypeUpstreamRulesCache        = "upstream.rules.cache"

	TypeSystemJobRun       = "system.job.run"
	TypeSystemEmailRetry   = "system.email.retry"
	TypeSystemRetentionRun = "system.retention.run"
	TypeSystemBlobGCRun    = "system.blob_gc.run"

	TypeSecurityAuthzDenied = "security.authz_denied"

	TypeCLIAdminCreate      = "cli.admin.create"
	TypeCLIAdminPasswd      = "cli.admin.passwd"
	TypeCLI2FAReset         = "cli.2fa.reset"
	TypeCLILinkSecretRotate = "cli.link_secret.rotate"
	TypeCLIBackup           = "cli.backup"
	TypeCLIJobRun           = "cli.job_run"

	TypePageView             = "page.view"
	TypeHTTPRead             = "http.read"
	TypeHTTPWrite            = "http.write"
	TypeHTTPRedirect         = "http.redirect"
	TypeHTTPNotFound         = "http.not_found"
	TypeHTTPMethodNotAllowed = "http.method_not_allowed"
	TypeHTTPError            = "http.error"
	TypeHTTPPanic            = "http.panic"
)

// Result values stored in audit_logs.result.
const (
	ResultOK      = "ok"
	ResultDenied  = "denied"
	ResultFailed  = "failed"
	ResultSkipped = "skipped"
)
