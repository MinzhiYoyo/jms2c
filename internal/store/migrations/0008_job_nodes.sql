-- Migration 0008: node inventory (v0.7)
--
-- "0007_job_nodes.sql". Version 0007 is already used by the geo administration
-- migration in this branch, so this file keeps the same schema under 0008 and
-- only adds a table plus indexes. No existing rows are rewritten.
--
-- job_nodes contains high-sensitivity node content (raw_line/raw_json can hold
-- passwords and UUIDs). Web queries must select only the safe columns exposed
-- by JobNodeRepo.ListSafe/ListSafeByJob.

CREATE TABLE IF NOT EXISTS job_nodes (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    job_name               TEXT    NOT NULL,
    artifact_slug          TEXT    NOT NULL DEFAULT '',
    node_key               TEXT    NOT NULL,
    name                   TEXT    NOT NULL DEFAULT '',
    original_name          TEXT    NOT NULL DEFAULT '',
    type                   TEXT    NOT NULL DEFAULT '',
    server                 TEXT    NOT NULL DEFAULT '',
    port                   INTEGER NOT NULL DEFAULT 0,
    network                TEXT    NOT NULL DEFAULT '',
    tls                    INTEGER NOT NULL DEFAULT 0,

    -- High-sensitivity raw content: never selected for pages, audits, mail,
    -- CSV or logs.
    raw_line               TEXT    NOT NULL DEFAULT '',
    raw_json               TEXT    NOT NULL DEFAULT '{}',

    -- Non-secret credential marker: a truncated SHA-256 over the credential
    -- material. It lets operators see that a password rotated without exposing
    -- the password or UUID. credential_complete marks required fields.
    credential_fingerprint TEXT    NOT NULL DEFAULT '',
    credential_complete    INTEGER NOT NULL DEFAULT 0,

    resolved_ip            TEXT    NOT NULL DEFAULT '',
    country_code           TEXT    NOT NULL DEFAULT '',
    country_source         TEXT    NOT NULL DEFAULT '',
    multi_location         INTEGER NOT NULL DEFAULT 0,
    db_build               INTEGER NOT NULL DEFAULT 0,
    seq                    INTEGER NOT NULL DEFAULT 0,

    status                 TEXT    NOT NULL DEFAULT 'available'
                           CHECK (status IN ('available', 'unavailable', 'removed', 'disabled')),
    first_seen             INTEGER NOT NULL,
    last_seen              INTEGER NOT NULL,
    last_run_id            INTEGER NOT NULL DEFAULT 0,
    last_version_id        INTEGER NOT NULL DEFAULT 0,
    removed_at             INTEGER NOT NULL DEFAULT 0
);

CREATE UNIQUE INDEX IF NOT EXISTS ux_job_nodes_key
    ON job_nodes(job_name, node_key);

CREATE INDEX IF NOT EXISTS ix_job_nodes_active
    ON job_nodes(job_name, status, country_code, seq);

CREATE INDEX IF NOT EXISTS ix_job_nodes_slug
    ON job_nodes(artifact_slug, status);

CREATE INDEX IF NOT EXISTS ix_job_nodes_removed
    ON job_nodes(status, removed_at);
