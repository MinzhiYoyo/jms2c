-- Migration 0001: initial v0.2 schema

CREATE TABLE IF NOT EXISTS users (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    email                 TEXT NOT NULL,
    name                  TEXT NOT NULL,
    password_hash         TEXT,
    role                  TEXT NOT NULL DEFAULT 'user'
                          CHECK (role IN ('admin', 'user')),
    status                TEXT NOT NULL DEFAULT 'invited'
                          CHECK (status IN ('invited', 'active', 'disabled', 'deleted')),
    email_verified_at     INTEGER,

    link_version          INTEGER NOT NULL DEFAULT 1,
    user_enabled          INTEGER NOT NULL DEFAULT 1,
    admin_blocked         INTEGER NOT NULL DEFAULT 0,
    link_expires_at       INTEGER,
    last_rotated_at       INTEGER,
    last_expiry_reminder_at INTEGER,
    last_expiry_reminder_for INTEGER,

    notify_updates        INTEGER NOT NULL DEFAULT 0,
    notify_expiry         INTEGER NOT NULL DEFAULT 1,

    created_at            INTEGER NOT NULL,
    updated_at            INTEGER NOT NULL,
    last_login_at         INTEGER,
    disabled_at           INTEGER,
    deleted_at            INTEGER
);

CREATE UNIQUE INDEX IF NOT EXISTS ux_users_email_active
    ON users(email) WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS one_time_tokens (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id),
    purpose     TEXT NOT NULL CHECK (purpose IN ('invite', 'reset')),
    token_hash  BLOB NOT NULL UNIQUE,
    expires_at  INTEGER NOT NULL,
    consumed_at INTEGER,
    created_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_ott_user_purpose ON one_time_tokens(user_id, purpose);

CREATE TABLE IF NOT EXISTS sessions (
    id_hash      BLOB PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users(id),
    csrf_token   TEXT NOT NULL,
    expires_at   INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    created_at   INTEGER NOT NULL,
    ip_hash      TEXT,
    user_agent   TEXT
);

CREATE INDEX IF NOT EXISTS ix_sessions_expires ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS ix_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS artifacts (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    slug               TEXT NOT NULL UNIQUE,
    filename           TEXT NOT NULL,
    content_type       TEXT NOT NULL,
    current_version_id INTEGER
);

CREATE TABLE IF NOT EXISTS artifact_versions (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    artifact_id  INTEGER NOT NULL REFERENCES artifacts(id),
    run_id       INTEGER,
    sha256       TEXT NOT NULL,
    size         INTEGER NOT NULL,
    storage_key  TEXT NOT NULL,
    summary_json TEXT,
    created_at   INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_versions_artifact ON artifact_versions(artifact_id, created_at);
CREATE UNIQUE INDEX IF NOT EXISTS ux_versions_artifact_sha ON artifact_versions(artifact_id, sha256);

CREATE TABLE IF NOT EXISTS runs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    job_name    TEXT NOT NULL,
    trigger     TEXT NOT NULL CHECK (trigger IN ('cron', 'manual', 'cli')),
    status      TEXT NOT NULL CHECK (status IN ('queued', 'running', 'success', 'failed', 'skipped')),
    changed     INTEGER NOT NULL DEFAULT 0,
    created_at  INTEGER NOT NULL,
    started_at  INTEGER,
    finished_at INTEGER,
    error       TEXT,
    log         TEXT
);

CREATE INDEX IF NOT EXISTS ix_runs_job_started ON runs(job_name, started_at);

CREATE TABLE IF NOT EXISTS download_events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER REFERENCES users(id),
    artifact_id   INTEGER,
    artifact_slug TEXT,
    version_id    INTEGER,
    request_host  TEXT,
    request_path  TEXT,
    ip_hash       TEXT,
    ip_raw        TEXT,
    user_agent    TEXT,
    status        INTEGER NOT NULL,
    bytes         INTEGER,
    duration_ms   INTEGER,
    created_at    INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_download_user_time ON download_events(user_id, created_at);
CREATE INDEX IF NOT EXISTS ix_download_time ON download_events(created_at);
CREATE INDEX IF NOT EXISTS ix_download_artifact ON download_events(artifact_slug, created_at);

CREATE TABLE IF NOT EXISTS audit_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id    INTEGER,
    actor_role  TEXT,
    action      TEXT NOT NULL,
    target_type TEXT,
    target_id   TEXT,
    detail_json TEXT,
    ip_hash     TEXT,
    ip_raw      TEXT,
    created_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_audit_actor_time ON audit_events(actor_id, created_at);
CREATE INDEX IF NOT EXISTS ix_audit_action_time ON audit_events(action, created_at);

CREATE TABLE IF NOT EXISTS email_outbox (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    to_email        TEXT NOT NULL,
    template        TEXT NOT NULL,
    payload_json    TEXT NOT NULL,
    dedupe_key      TEXT,
    status          TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'sending', 'sent', 'failed')),
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL,
    last_error      TEXT,
    created_at      INTEGER NOT NULL,
    sent_at         INTEGER
);

CREATE UNIQUE INDEX IF NOT EXISTS ux_email_dedupe ON email_outbox(to_email, template, dedupe_key)
    WHERE dedupe_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_email_pending ON email_outbox(status, next_attempt_at);
CREATE INDEX IF NOT EXISTS ix_email_to_sent ON email_outbox(to_email, sent_at);

CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    applied_at INTEGER NOT NULL
);
