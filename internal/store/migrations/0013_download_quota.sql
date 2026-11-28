-- Migration 0013: per-user and per-link daily download usage (v0.9)
--
-- Aggregates only. No foreign keys: users and links may be deleted while usage
-- is kept for troubleshooting until retention cleanup. `day` is a local date
-- string (YYYY-MM-DD) and updated_at is UTC Unix seconds.
--
-- Expand-only: download_events and audit_logs stay the authoritative event
-- history; these tables are derived counters used by quota checks.

CREATE TABLE IF NOT EXISTS download_usage_daily (
    user_id    INTEGER NOT NULL,
    day        TEXT    NOT NULL,
    requests   INTEGER NOT NULL DEFAULT 0,
    bytes      INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, day)
);

CREATE INDEX IF NOT EXISTS ix_download_usage_day
    ON download_usage_daily(day);

CREATE TABLE IF NOT EXISTS download_usage_link_daily (
    link_id    INTEGER NOT NULL,
    user_id    INTEGER NOT NULL,
    day        TEXT    NOT NULL,
    requests   INTEGER NOT NULL DEFAULT 0,
    bytes      INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (link_id, day)
);

CREATE INDEX IF NOT EXISTS ix_download_usage_link_day
    ON download_usage_link_daily(day);
