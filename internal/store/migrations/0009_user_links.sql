-- Migration 0009: per-user download links (v0.8)
--
-- Creates user_links, backfills one default link per user from the v0.5/v0.7
-- users columns, and adds audit_logs.link_id for per-link download statistics.
--
-- Expand-only: the users link columns stay authoritative mirrors for rollback
-- until v0.9. The backfill skips users that already have any link, so a manual
-- rerun after a failed attempt cannot insert a second default row; the
-- ux_user_links_default partial unique index is the final guard.
--
-- SQLite has no "ADD COLUMN IF NOT EXISTS"; schema_migrations guarantees this
-- file runs at most once per database.

CREATE TABLE IF NOT EXISTS user_links (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id                 INTEGER NOT NULL REFERENCES users(id),
    name                    TEXT    NOT NULL,
    token_version           INTEGER NOT NULL DEFAULT 1
                            CHECK (token_version > 0),
    user_enabled            INTEGER NOT NULL DEFAULT 1
                            CHECK (user_enabled IN (0, 1)),
    admin_blocked           INTEGER NOT NULL DEFAULT 0
                            CHECK (admin_blocked IN (0, 1)),
    expires_at              INTEGER,
    is_default              INTEGER NOT NULL DEFAULT 0
                            CHECK (is_default IN (0, 1)),
    last_used_at            INTEGER,
    last_rotated_at         INTEGER,
    last_expiry_reminder_at INTEGER,
    last_expiry_reminder_for INTEGER,
    created_at              INTEGER NOT NULL,
    updated_at              INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS ux_user_links_default
    ON user_links(user_id) WHERE is_default = 1;

CREATE UNIQUE INDEX IF NOT EXISTS ux_user_links_name
    ON user_links(user_id, name COLLATE NOCASE);

CREATE INDEX IF NOT EXISTS ix_user_links_user
    ON user_links(user_id, created_at);

INSERT INTO user_links (
    user_id, name, token_version, user_enabled, admin_blocked,
    expires_at, is_default, last_rotated_at,
    last_expiry_reminder_at, last_expiry_reminder_for,
    created_at, updated_at
)
SELECT
    u.id, '默认链接', u.link_version, u.user_enabled, u.admin_blocked,
    u.link_expires_at, 1, u.last_rotated_at,
    u.last_expiry_reminder_at, u.last_expiry_reminder_for,
    u.created_at, u.updated_at
FROM users AS u
WHERE NOT EXISTS (
    SELECT 1 FROM user_links AS l WHERE l.user_id = u.id
);

ALTER TABLE audit_logs ADD COLUMN link_id INTEGER;

CREATE INDEX IF NOT EXISTS ix_audit_logs_link_time
    ON audit_logs(link_id, created_at DESC)
    WHERE link_id IS NOT NULL;
