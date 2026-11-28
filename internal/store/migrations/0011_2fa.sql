-- Migration 0011: TOTP two-factor authentication (v0.8)
--
-- New tables only; no data backfill. user_totp holds at most one row per user,
-- user_recovery_codes keeps consumed rows for audit de-duplication, and
-- mfa_challenges is a short-lived second-factor challenge keyed by SHA-256 of

CREATE TABLE IF NOT EXISTS user_totp (
    user_id             INTEGER PRIMARY KEY REFERENCES users(id),
    secret_ciphertext   BLOB    NOT NULL,
    secret_nonce        BLOB    NOT NULL,
    key_version         INTEGER NOT NULL DEFAULT 1,
    confirmed_at        INTEGER,
    last_used_step      INTEGER NOT NULL DEFAULT 0,
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS user_recovery_codes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id),
    code_hash   BLOB    NOT NULL,
    consumed_at INTEGER,
    created_at  INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS ux_recovery_user_hash
    ON user_recovery_codes(user_id, code_hash);

CREATE INDEX IF NOT EXISTS ix_recovery_user
    ON user_recovery_codes(user_id, consumed_at);

CREATE TABLE IF NOT EXISTS mfa_challenges (
    id_hash         BLOB PRIMARY KEY,
    user_id         INTEGER NOT NULL REFERENCES users(id),
    csrf_token      TEXT    NOT NULL,
    remember        INTEGER NOT NULL DEFAULT 0,
    return_to       TEXT    NOT NULL DEFAULT '',
    attempts        INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL,
    last_attempt_at INTEGER,
    expires_at      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_mfa_challenges_expires
    ON mfa_challenges(expires_at);
