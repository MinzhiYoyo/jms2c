-- Migration 0004: geo naming persistence (v0.6)
--
-- Geo data lives in dedicated business tables and never enters audit_logs.
-- geo_assignments keeps one active row per node and per country sequence; old
-- rows are deactivated instead of deleted so a returning node can reuse its
-- slot and the country-change history stays readable.

CREATE TABLE IF NOT EXISTS geo_assignments (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    job_name      TEXT    NOT NULL,
    node_key      TEXT    NOT NULL,
    country_code  TEXT    NOT NULL,
    seq           INTEGER NOT NULL,
    display_name  TEXT    NOT NULL,
    original_name TEXT    NOT NULL,
    active        INTEGER NOT NULL DEFAULT 1,
    first_seen    INTEGER NOT NULL,
    last_seen     INTEGER NOT NULL,
    db_build      INTEGER NOT NULL DEFAULT 0,
    source        TEXT    NOT NULL DEFAULT ''
);

CREATE UNIQUE INDEX IF NOT EXISTS geo_assignments_active_node
    ON geo_assignments(job_name, node_key)
    WHERE active = 1;

CREATE UNIQUE INDEX IF NOT EXISTS geo_assignments_active_seq
    ON geo_assignments(job_name, country_code, seq)
    WHERE active = 1;

CREATE INDEX IF NOT EXISTS ix_geo_assignments_job_node
    ON geo_assignments(job_name, node_key);

CREATE INDEX IF NOT EXISTS ix_geo_assignments_job_time
    ON geo_assignments(job_name, last_seen DESC);

CREATE TABLE IF NOT EXISTS geo_seq_counters (
    job_name     TEXT    NOT NULL,
    country_code TEXT    NOT NULL,
    next_seq     INTEGER NOT NULL,
    PRIMARY KEY (job_name, country_code)
);

CREATE TABLE IF NOT EXISTS geo_cache (
    ip           TEXT PRIMARY KEY,
    country_code TEXT,
    source       TEXT,
    db_build     INTEGER,
    checked_at   INTEGER
);

CREATE TABLE IF NOT EXISTS geo_dns_cache (
    host         TEXT PRIMARY KEY,
    ips          TEXT,
    selected_ip  TEXT,
    country_code TEXT,
    multi        INTEGER,
    resolved_at  INTEGER,
    last_ok_at   INTEGER
);

CREATE TABLE IF NOT EXISTS geo_overrides (
    job_name     TEXT NOT NULL,
    node_key     TEXT NOT NULL,
    country_code TEXT NOT NULL,
    note         TEXT,
    updated_at   INTEGER NOT NULL,
    PRIMARY KEY (job_name, node_key)
);
