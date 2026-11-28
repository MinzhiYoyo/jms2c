-- Migration 0003: unified audit log (v0.6)
--
-- Creates the single audit_logs table, copies the legacy audit_events and
-- download_events rows into it, and keeps the old tables under *_legacy names.
--
-- Compatibility views named audit_events / download_events are kept for the
-- v0.5 code paths that are removed in stage 2 of task 0006. They accept inserts
-- through INSTEAD OF triggers so an intermediate build (or a v0.5 rollback
-- binary) keeps working; drop them together with the legacy tables once the
-- old repos are gone.

CREATE TABLE IF NOT EXISTS audit_logs (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_type             TEXT    NOT NULL,
    created_at             INTEGER NOT NULL,

    request_id             TEXT    NOT NULL DEFAULT '',
    source                 TEXT    NOT NULL DEFAULT 'web',

    actor_id               INTEGER,
    actor_role             TEXT    NOT NULL DEFAULT '',
    actor_name             TEXT    NOT NULL DEFAULT '',
    actor_email            TEXT    NOT NULL DEFAULT '',

    ip                     TEXT    NOT NULL DEFAULT '',
    ip_source              TEXT    NOT NULL DEFAULT '',

    method                 TEXT    NOT NULL DEFAULT '',
    protocol               TEXT    NOT NULL DEFAULT '',
    host                   TEXT    NOT NULL DEFAULT '',
    path                   TEXT    NOT NULL DEFAULT '',
    query                  TEXT    NOT NULL DEFAULT '',
    request_content_type   TEXT    NOT NULL DEFAULT '',
    request_bytes          INTEGER NOT NULL DEFAULT 0,

    status_code            INTEGER NOT NULL DEFAULT 0,
    response_content_type  TEXT    NOT NULL DEFAULT '',
    response_bytes         INTEGER NOT NULL DEFAULT 0,
    duration_ms            INTEGER NOT NULL DEFAULT 0,

    result                 TEXT    NOT NULL DEFAULT 'ok',
    reason                 TEXT    NOT NULL DEFAULT '',
    error                  TEXT    NOT NULL DEFAULT '',

    target_type            TEXT    NOT NULL DEFAULT '',
    target_id              TEXT    NOT NULL DEFAULT '',
    target_label           TEXT    NOT NULL DEFAULT '',

    user_agent             TEXT    NOT NULL DEFAULT '',
    referer                TEXT    NOT NULL DEFAULT '',
    accept_language        TEXT    NOT NULL DEFAULT '',

    device_type            TEXT    NOT NULL DEFAULT '',
    os_name                TEXT    NOT NULL DEFAULT '',
    os_version             TEXT    NOT NULL DEFAULT '',
    client_name            TEXT    NOT NULL DEFAULT '',
    client_version         TEXT    NOT NULL DEFAULT '',
    browser_name           TEXT    NOT NULL DEFAULT '',
    browser_version        TEXT    NOT NULL DEFAULT '',

    detail_json            TEXT    NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS ix_audit_logs_type_time
    ON audit_logs(audit_type, created_at DESC);
CREATE INDEX IF NOT EXISTS ix_audit_logs_time
    ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS ix_audit_logs_actor_time
    ON audit_logs(actor_id, created_at DESC);
CREATE INDEX IF NOT EXISTS ix_audit_logs_target_time
    ON audit_logs(target_type, target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS ix_audit_logs_request
    ON audit_logs(request_id);
CREATE INDEX IF NOT EXISTS ix_audit_logs_status_time
    ON audit_logs(status_code, created_at DESC);
CREATE INDEX IF NOT EXISTS ix_audit_logs_result_time
    ON audit_logs(result, created_at DESC);
CREATE INDEX IF NOT EXISTS ix_audit_logs_ip_time
    ON audit_logs(ip, created_at DESC);
CREATE INDEX IF NOT EXISTS ix_audit_logs_device_time
    ON audit_logs(device_type, created_at DESC);
CREATE INDEX IF NOT EXISTS ix_audit_logs_client_time
    ON audit_logs(client_name, created_at DESC);
-- Supporting index for the source filter (web/cli/job/system).
CREATE INDEX IF NOT EXISTS ix_audit_logs_source_time
    ON audit_logs(source, created_at DESC);

-- audit_events -> audit_logs
--
-- Old action values are mapped to dotted types. Both the names listed in the
-- spec and the names actually written by v0.5 are handled; anything else keeps
-- its original value under legacy.<action>.
INSERT INTO audit_logs (
    audit_type, created_at, source,
    actor_id, actor_role, actor_name, actor_email,
    ip, result,
    target_type, target_id, target_label,
    detail_json
)
SELECT
    CASE
        WHEN action = 'login' THEN 'auth.login'
        WHEN action = 'login_failed' THEN 'auth.login_failed'
        WHEN action = 'logout' THEN 'auth.logout'
        WHEN action IN ('password_change', 'password_changed') THEN 'auth.password.change'
        WHEN action = 'password_reset' THEN 'auth.password.reset'
        WHEN action IN ('password_reset_request', 'password_reset_requested') THEN 'auth.password.reset_request'
        WHEN action = 'password_reset_failed' THEN 'auth.password.reset_failed'
        WHEN action IN ('invite_accept', 'invite_accepted') THEN 'auth.invite.accept'
        WHEN action = 'invite_accept_failed' THEN 'auth.invite.accept_failed'
        WHEN action IN ('user_create', 'user_created') THEN 'admin.user.create'
        WHEN action IN ('user_disable', 'user_disabled') THEN 'admin.user.disable'
        WHEN action IN ('user_enable', 'user_enabled') THEN 'admin.user.enable'
        WHEN action IN ('user_delete', 'user_deleted') THEN 'admin.user.delete'
        WHEN action IN ('user_invite_resend', 'user_reinvited') THEN 'admin.user.invite_resend'
        WHEN action IN ('user_password_reset_send', 'user_reset_sent') THEN 'admin.user.password_reset_send'
        WHEN action IN ('user_email_change', 'user_email_changed') THEN 'admin.user.email_change'
        WHEN action IN ('user_role_change', 'user_role_changed') THEN 'admin.user.role_change'
        WHEN action IN ('user_notifications_change', 'user_notifications_changed') THEN 'admin.user.notifications_change'
        WHEN action IN ('link_rotate', 'link_rotated') THEN 'admin.link.rotate'
        WHEN action IN ('link_expiry', 'link_expiry_set', 'link_expiry_changed') THEN 'admin.link.expiry_set'
        WHEN action IN ('link_toggle', 'link_toggled') THEN 'admin.link.toggle'
        WHEN action IN ('link_block', 'link_blocked') THEN 'admin.link.block'
        WHEN action IN ('link_unblock', 'link_unblocked') THEN 'admin.link.unblock'
        WHEN action = 'email_retried' THEN 'system.email.retry'
        WHEN action = 'backup' THEN 'cli.backup'
        WHEN action IN ('admin_create', 'admin_created') THEN 'cli.admin.create'
        WHEN action = 'admin_passwd' THEN 'cli.admin.passwd'
        WHEN action = 'rotate_link_secret' THEN 'cli.link_secret.rotate'
        ELSE 'legacy.' || action
    END,
    created_at,
    CASE
        WHEN actor_role = 'system' THEN 'system'
        WHEN actor_role = 'cli' THEN 'cli'
        ELSE 'web'
    END,
    actor_id,
    COALESCE(actor_role, ''),
    CASE
        WHEN actor_role = 'system' THEN 'system'
        WHEN actor_role = 'cli' THEN 'cli'
        ELSE ''
    END,
    '',
    COALESCE(ip_raw, ''),
    'ok',
    COALESCE(target_type, ''),
    COALESCE(target_id, ''),
    '',
    CASE
        WHEN detail_json IS NULL OR TRIM(detail_json) = '' THEN
            json_object('legacy_action', action,
                        'business', json_object('legacy_action', action))
        WHEN json_valid(detail_json) AND json_type(detail_json) = 'object' THEN
            json_set(detail_json,
                     '$.legacy_action', action,
                     '$.business.legacy_action', action)
        WHEN json_valid(detail_json) THEN
            json_object('legacy_action', action,
                        'original', json(detail_json),
                        'business', json_object('legacy_action', action))
        ELSE
            json_object('legacy_action', action,
                        'original_raw', detail_json,
                        'business', json_object('legacy_action', action))
    END
FROM audit_events;

-- download_events -> audit_logs
--
-- 200/304 are successful serves; everything else is a denied download. Device
-- and client data stays in its dedicated columns and is also copied into
-- detail_json.business for detail rendering.
INSERT INTO audit_logs (
    audit_type, created_at, request_id, source,
    actor_id, actor_role,
    ip, ip_source,
    method, protocol, host, path,
    status_code, response_bytes, duration_ms,
    result, reason,
    target_type, target_id, target_label,
    user_agent, referer, accept_language,
    device_type, os_name, os_version, client_name, client_version,
    browser_name, browser_version,
    detail_json
)
SELECT
    CASE WHEN status IN (200, 304) THEN 'download.serve' ELSE 'download.denied' END,
    created_at,
    COALESCE(request_id, ''),
    'web',
    user_id,
    CASE WHEN user_id IS NULL THEN 'anonymous' ELSE 'user' END,
    COALESCE(ip_raw, ''),
    COALESCE(ip_source, ''),
    COALESCE(method, ''),
    COALESCE(protocol, ''),
    COALESCE(request_host, ''),
    COALESCE(request_path, ''),
    status,
    COALESCE(bytes, 0),
    COALESCE(duration_ms, 0),
    CASE
        WHEN status IN (200, 304) THEN 'ok'
        WHEN status >= 500 THEN 'failed'
        ELSE 'denied'
    END,
    COALESCE(reason, ''),
    CASE WHEN artifact_slug IS NULL OR artifact_slug = '' THEN '' ELSE 'artifact' END,
    COALESCE(artifact_slug, ''),
    COALESCE(artifact_slug, ''),
    COALESCE(user_agent, ''),
    COALESCE(referer, ''),
    COALESCE(accept_language, ''),
    COALESCE(device_type, ''),
    COALESCE(os_name, ''),
    COALESCE(os_version, ''),
    COALESCE(client_name, ''),
    COALESCE(client_version, ''),
    COALESCE(browser_name, ''),
    COALESCE(browser_version, ''),
    json_object('business', json_object(
        'artifact_id', artifact_id,
        'artifact_slug', COALESCE(artifact_slug, ''),
        'version_id', version_id,
        'device_type', COALESCE(device_type, ''),
        'os_name', COALESCE(os_name, ''),
        'os_version', COALESCE(os_version, ''),
        'client_name', COALESCE(client_name, ''),
        'client_version', COALESCE(client_version, ''),
        'browser_name', COALESCE(browser_name, ''),
        'browser_version', COALESCE(browser_version, ''),
        'extra_json', CASE
            WHEN extra_json IS NULL OR TRIM(extra_json) = '' THEN NULL
            WHEN json_valid(extra_json) THEN json(extra_json)
            ELSE extra_json
        END
    ))
FROM download_events;

-- Keep a rollback copy of the original tables; they are dropped only after a
-- full release has been validated.
ALTER TABLE audit_events RENAME TO audit_events_legacy;
ALTER TABLE download_events RENAME TO download_events_legacy;

-- Temporary stage-0 compatibility shims. Removed with the old repos.
CREATE VIEW IF NOT EXISTS audit_events AS
    SELECT * FROM audit_events_legacy;

CREATE TRIGGER IF NOT EXISTS trg_audit_events_legacy_insert
INSTEAD OF INSERT ON audit_events
BEGIN
    INSERT INTO audit_events_legacy (
        actor_id, actor_role, action, target_type, target_id,
        detail_json, ip_hash, ip_raw, created_at
    ) VALUES (
        NEW.actor_id, NEW.actor_role, NEW.action, NEW.target_type, NEW.target_id,
        NEW.detail_json, NEW.ip_hash, NEW.ip_raw, NEW.created_at
    );
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_events_legacy_delete
INSTEAD OF DELETE ON audit_events
BEGIN
    DELETE FROM audit_events_legacy WHERE id = OLD.id;
END;

CREATE VIEW IF NOT EXISTS download_events AS
    SELECT * FROM download_events_legacy;

CREATE TRIGGER IF NOT EXISTS trg_download_events_legacy_insert
INSTEAD OF INSERT ON download_events
BEGIN
    INSERT INTO download_events_legacy (
        user_id, artifact_id, artifact_slug, version_id, request_host,
        request_path, ip_hash, ip_raw, user_agent, status, bytes,
        duration_ms, created_at, reason, ip_source, method, protocol,
        accept_language, referer, device_type, os_name, os_version,
        client_name, client_version, browser_name, browser_version,
        request_id, extra_json
    ) VALUES (
        NEW.user_id, NEW.artifact_id, NEW.artifact_slug, NEW.version_id, NEW.request_host,
        NEW.request_path, NEW.ip_hash, NEW.ip_raw, NEW.user_agent, NEW.status, NEW.bytes,
        NEW.duration_ms, NEW.created_at, NEW.reason, NEW.ip_source, NEW.method, NEW.protocol,
        NEW.accept_language, NEW.referer, NEW.device_type, NEW.os_name, NEW.os_version,
        NEW.client_name, NEW.client_version, NEW.browser_name, NEW.browser_version,
        NEW.request_id, NEW.extra_json
    );
END;

CREATE TRIGGER IF NOT EXISTS trg_download_events_legacy_delete
INSTEAD OF DELETE ON download_events
BEGIN
    DELETE FROM download_events_legacy WHERE id = OLD.id;
END;
