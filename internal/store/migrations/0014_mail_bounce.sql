-- Migration 0014: mail bounces and recipient suppressions (v0.9)
--
-- email_outbox.message_id lets DSNs match the message that was sent. Old rows
-- default to an empty string and can only be matched by recipient.
--
-- email_bounces keeps the bounce history; email_suppressions keeps at most one
-- active suppression per normalized address. Neither table has foreign keys:
-- outbox rows are cleaned by retention while bounce history and suppressions
--
-- Expand-only: no existing rows are rewritten and no table is dropped.

ALTER TABLE email_outbox
    ADD COLUMN message_id TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS ix_email_outbox_message
    ON email_outbox(message_id);

CREATE TABLE IF NOT EXISTS email_bounces (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    email           TEXT    NOT NULL,
    user_id         INTEGER,
    outbox_id       INTEGER,
    template        TEXT    NOT NULL DEFAULT '',
    kind            TEXT    NOT NULL
                    CHECK (kind IN ('hard', 'soft', 'message', 'dsn')),
    source          TEXT    NOT NULL
                    CHECK (source IN ('smtp', 'dsn', 'manual')),
    smtp_code       INTEGER NOT NULL DEFAULT 0,
    enhanced_status TEXT    NOT NULL DEFAULT '',
    diagnostic      TEXT    NOT NULL DEFAULT '',
    message_id      TEXT    NOT NULL DEFAULT '',
    created_at      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_email_bounces_email_time
    ON email_bounces(email, created_at DESC);

CREATE INDEX IF NOT EXISTS ix_email_bounces_time
    ON email_bounces(created_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS ux_email_bounces_dsn
    ON email_bounces(message_id, email)
    WHERE source = 'dsn' AND message_id <> '';

CREATE TABLE IF NOT EXISTS email_suppressions (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    email          TEXT    NOT NULL,
    user_id        INTEGER,
    reason         TEXT    NOT NULL
                   CHECK (reason IN ('hard_bounce', 'manual')),
    bounce_id      INTEGER,
    created_by     INTEGER,
    created_at     INTEGER NOT NULL,
    released_by    INTEGER,
    released_at    INTEGER,
    release_reason TEXT    NOT NULL DEFAULT ''
);

CREATE UNIQUE INDEX IF NOT EXISTS ux_email_suppressions_active
    ON email_suppressions(email)
    WHERE released_at IS NULL;

CREATE INDEX IF NOT EXISTS ix_email_suppressions_email
    ON email_suppressions(email, created_at DESC);
