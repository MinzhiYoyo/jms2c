-- Migration 0017: R3 foundation (v0.10)
--
-- Incremental only: no table, column, view or trigger is dropped. The old
-- user_links model stays readable until the R3 web layer replaces it.
--
-- This migration:
--   1. maps the legacy invited/deleted statuses to disabled;
--   2. keeps at most one administrator row (the smallest id);
--   3. backfills users.link_version from the default user_links row;
--   4. creates the R3 rate-limit and login-lock tables;
--   5. adds artifact_versions.storage_ref and email_outbox.failed_at.
--
-- users.link_version already exists since 0001 (NOT NULL DEFAULT 1), so no
-- ALTER is needed here; SQLite has no "ADD COLUMN IF NOT EXISTS" and a repeated
-- ALTER would fail on a fresh database. The ALTERs below run once because
-- schema_migrations records version 17.

UPDATE users
SET status = 'disabled', updated_at = unixepoch()
WHERE status IN ('invited', 'deleted');

-- Keep the smallest admin id as the single administrator. Any other admin row
-- becomes a regular user; its status/email/password are preserved.
UPDATE users
SET role = 'user', updated_at = unixepoch()
WHERE role = 'admin'
  AND id > (SELECT MIN(id) FROM users WHERE role = 'admin');

-- The single administrator row must stay active after the status mapping.
UPDATE users
SET status = 'active', disabled_at = NULL, updated_at = unixepoch()
WHERE id = (SELECT MIN(id) FROM users WHERE role = 'admin' AND deleted_at IS NULL)
  AND status <> 'active';

-- Backfill only rows that have no usable version (NULL/<=0). The default link
-- is the only surviving link after the R3 transition; user_links exists since
-- migration 0009, so the subquery is always resolvable on an upgrade path.
UPDATE users
SET link_version = (
        SELECT l.token_version
        FROM user_links AS l
        WHERE l.user_id = users.id AND l.is_default = 1
        LIMIT 1
    ),
    updated_at = unixepoch()
WHERE (link_version IS NULL OR link_version <= 0)
  AND EXISTS (
        SELECT 1 FROM user_links AS l
        WHERE l.user_id = users.id AND l.is_default = 1
    );

UPDATE users
SET link_version = 1, updated_at = unixepoch()
WHERE link_version IS NULL OR link_version <= 0;

-- R3 sensitive-operation rate limiting. Keys are SHA-256 digests; plain emails,
CREATE TABLE IF NOT EXISTS rate_limit_buckets (
    scope        TEXT NOT NULL,
    key_hash     TEXT NOT NULL,
    window_start INTEGER NOT NULL,
    count        INTEGER NOT NULL DEFAULT 0,
    expires_at   INTEGER NOT NULL,
    PRIMARY KEY (scope, key_hash, window_start)
);

CREATE INDEX IF NOT EXISTS ix_rate_limit_expires
    ON rate_limit_buckets(expires_at);

CREATE TABLE IF NOT EXISTS login_locks (
    email_hash   TEXT NOT NULL,
    ip_hash      TEXT NOT NULL,
    failures     INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER,
    updated_at   INTEGER NOT NULL,
    PRIMARY KEY (email_hash, ip_hash)
);

-- Logical content-addressed reference for artifact objects. Nullable on
-- purpose: the backfill is performed by the storage migration command.
ALTER TABLE artifact_versions ADD COLUMN storage_ref TEXT;

ALTER TABLE email_outbox ADD COLUMN failed_at INTEGER;
