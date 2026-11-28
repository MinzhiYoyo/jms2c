-- Migration 0007: geo administration (v0.7)
--
-- Builds on 0004_geo.sql. The v0.6 schema already used a composite
-- (job_name, node_key) primary key for geo_overrides, so the table is kept and
-- only the missing audit column is added. Older single-column prototype
--
-- SQLite has no "ADD COLUMN IF NOT EXISTS". These ALTER statements are safe
-- because every database reaches this migration with 0004 applied exactly
-- once, and schema_migrations prevents this file from running twice.

ALTER TABLE geo_overrides ADD COLUMN updated_by INTEGER;

ALTER TABLE geo_assignments ADD COLUMN server TEXT NOT NULL DEFAULT '';
ALTER TABLE geo_assignments ADD COLUMN port INTEGER NOT NULL DEFAULT 0;
ALTER TABLE geo_assignments ADD COLUMN aliases_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE geo_assignments ADD COLUMN last_run_id INTEGER;

CREATE TABLE IF NOT EXISTS geo_mmdb_versions (
    filename         TEXT    NOT NULL PRIMARY KEY,
    database_type    TEXT    NOT NULL DEFAULT '',
    build_epoch      INTEGER NOT NULL DEFAULT 0,
    ip_version       INTEGER NOT NULL DEFAULT 0,
    size_bytes       INTEGER NOT NULL DEFAULT 0,
    sha256           TEXT    NOT NULL DEFAULT '',
    status           TEXT    NOT NULL DEFAULT 'candidate'
                     CHECK (status IN ('candidate', 'active', 'retired', 'rejected')),
    validation_error TEXT    NOT NULL DEFAULT '',
    activated_at     INTEGER,
    activated_by     INTEGER,
    created_at       INTEGER NOT NULL
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS ix_geo_assignments_job_country_seq
    ON geo_assignments(job_name, country_code, seq);

CREATE INDEX IF NOT EXISTS ix_geo_assignments_active_aliases
    ON geo_assignments(job_name, active)
    WHERE active = 1;

CREATE INDEX IF NOT EXISTS ix_geo_overrides_updated
    ON geo_overrides(updated_at DESC);

CREATE INDEX IF NOT EXISTS ix_geo_mmdb_versions_status
    ON geo_mmdb_versions(status, activated_at DESC);
