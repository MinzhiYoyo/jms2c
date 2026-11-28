-- Migration 0006: account lifecycle (v0.7)
--
-- Soft deletion already sets status='deleted' and deleted_at. This migration
-- remembers the status before deletion so a restore can return the account to
-- active/disabled/invited, and records the last restore time.
--
-- email_outbox.user_id lets an account deletion remove only that account's
-- unsent invite/reset mail. Old outbox rows keep user_id NULL and are handled
-- by the fallback by-email cleanup.
--
-- The existing partial unique index ux_users_email_active is intentionally
-- unchanged: only non-deleted users reserve an email address.
--
-- No CHECK constraint is added for deleted_from_status. SQLite has migration
-- restrictions for CHECK on existing tables; the application validates the
-- value (invited, active, disabled or NULL for rows deleted before v0.7).

ALTER TABLE users ADD COLUMN deleted_from_status TEXT;
ALTER TABLE users ADD COLUMN restored_at INTEGER;

CREATE INDEX IF NOT EXISTS ix_users_status_created
    ON users(status, created_at DESC);

CREATE INDEX IF NOT EXISTS ix_users_deleted_at
    ON users(deleted_at)
    WHERE deleted_at IS NOT NULL;

ALTER TABLE email_outbox ADD COLUMN user_id INTEGER;

CREATE INDEX IF NOT EXISTS ix_email_user_status
    ON email_outbox(user_id, status);
