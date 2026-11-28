-- Migration 0015: weekly digest preferences, node diffs and storage backend (v0.9)
--
-- Users opt in to the weekly digest and node-level diffs; both default to 0 so
-- existing accounts keep their current behaviour. artifact_versions stores the
-- node-name summary produced at publish time and the backend that holds the
-- object. Old versions are recorded as 'local', matching the only backend that
-- existed before v0.9.
--
-- Decision: storage_backend and ix_versions_backend live in this migration,
-- together with the other artifact_versions columns. 0016_storage_backend.sql
-- is therefore an intentional no-op compatibility checkpoint; see its header.
-- SQLite has no ADD COLUMN IF NOT EXISTS, so repeating the ALTER would make a
-- fresh database fail.
--
--
-- Expand-only: old code ignores the new columns; no data is rewritten.

ALTER TABLE users
    ADD COLUMN notify_weekly_digest INTEGER NOT NULL DEFAULT 0;

ALTER TABLE users
    ADD COLUMN notify_node_diff INTEGER NOT NULL DEFAULT 0;

ALTER TABLE artifact_versions
    ADD COLUMN storage_backend TEXT NOT NULL DEFAULT 'local';

ALTER TABLE artifact_versions
    ADD COLUMN node_count INTEGER NOT NULL DEFAULT 0;

ALTER TABLE artifact_versions
    ADD COLUMN node_names_json TEXT;

ALTER TABLE artifact_versions
    ADD COLUMN node_added INTEGER NOT NULL DEFAULT 0;

ALTER TABLE artifact_versions
    ADD COLUMN node_removed INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS ix_versions_backend
    ON artifact_versions(storage_backend);
