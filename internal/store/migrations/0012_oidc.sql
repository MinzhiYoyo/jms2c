-- Migration 0012: OIDC identities and authorization state (v0.8)
--
-- New tables only; no data backfill. (provider_id, subject) is the durable
-- binding key, plus one identity per user per provider. oidc_states holds
-- one-time authorization requests keyed by SHA-256 of the state value.

CREATE TABLE IF NOT EXISTS user_identities (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id            INTEGER NOT NULL REFERENCES users(id),
    provider_id        TEXT    NOT NULL,
    issuer             TEXT    NOT NULL,
    subject            TEXT    NOT NULL,
    email_at_provider  TEXT    NOT NULL,
    created_at         INTEGER NOT NULL,
    last_login_at      INTEGER,
    last_email_at      INTEGER
);

CREATE UNIQUE INDEX IF NOT EXISTS ux_identity_provider_subject
    ON user_identities(provider_id, subject);

CREATE UNIQUE INDEX IF NOT EXISTS ux_identity_user_provider
    ON user_identities(user_id, provider_id);

CREATE INDEX IF NOT EXISTS ix_identity_user
    ON user_identities(user_id);

CREATE TABLE IF NOT EXISTS oidc_states (
    state_hash     BLOB PRIMARY KEY,
    provider_id    TEXT    NOT NULL,
    nonce          TEXT    NOT NULL,
    pkce_verifier  TEXT    NOT NULL,
    mode           TEXT    NOT NULL CHECK (mode IN ('login', 'bind')),
    user_id        INTEGER,
    return_to      TEXT    NOT NULL DEFAULT '',
    created_at     INTEGER NOT NULL,
    expires_at     INTEGER NOT NULL,
    consumed_at    INTEGER
);

CREATE INDEX IF NOT EXISTS ix_oidc_states_expires
    ON oidc_states(expires_at);
