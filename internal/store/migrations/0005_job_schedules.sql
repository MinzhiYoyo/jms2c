-- Migration 0005: job schedule overrides (v0.7)
--
-- config.yaml stays the source of job definitions. This table only stores an
-- administrator's explicit cron override, pause flag and optimistic revision.
-- Deleting a row returns that job to the configured cron. Orphan rows (jobs no
-- longer present in config) are ignored by the scheduler and can be deleted by
-- an administrator.

CREATE TABLE IF NOT EXISTS job_schedules (
    job_name    TEXT    NOT NULL PRIMARY KEY,
    enabled     INTEGER NOT NULL DEFAULT 1
                CHECK (enabled IN (0, 1)),
    cron        TEXT    NOT NULL
                CHECK (length(cron) BETWEEN 1 AND 128),
    timezone    TEXT    NOT NULL,
    revision    INTEGER NOT NULL DEFAULT 1,
    updated_by  INTEGER,
    updated_at  INTEGER NOT NULL
) WITHOUT ROWID;
