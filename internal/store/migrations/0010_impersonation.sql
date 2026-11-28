-- Migration 0010: read-only admin impersonation (v0.8)
--
-- New table only; users, sessions and audit_logs are unchanged. Ended rows are
-- kept for audit correlation and cleaned by the daily maintenance task.

CREATE TABLE IF NOT EXISTS impersonation_sessions (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash          BLOB    NOT NULL UNIQUE,
    admin_id            INTEGER NOT NULL REFERENCES users(id),
    target_user_id      INTEGER NOT NULL REFERENCES users(id),
    admin_session_hash  BLOB    NOT NULL,
    csrf_token          TEXT    NOT NULL,
    reason              TEXT    NOT NULL DEFAULT '',
    created_at          INTEGER NOT NULL,
    expires_at          INTEGER NOT NULL,
    last_seen_at        INTEGER NOT NULL,
    ended_at            INTEGER,
    end_reason          TEXT    NOT NULL DEFAULT ''
);

CREATE UNIQUE INDEX IF NOT EXISTS ux_impersonation_active_admin
    ON impersonation_sessions(admin_id) WHERE ended_at IS NULL;

CREATE INDEX IF NOT EXISTS ix_impersonation_target
    ON impersonation_sessions(target_user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS ix_impersonation_expires
    ON impersonation_sessions(expires_at) WHERE ended_at IS NULL;
