package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

const jobScheduleColumns = `job_name, enabled, cron, timezone, revision, updated_by, updated_at`

func (r *scheduleRepo) Get(ctx context.Context, jobName string) (*JobSchedule, error) {
	jobName = strings.TrimSpace(jobName)
	var s JobSchedule
	var enabled int
	var updatedBy sql.NullInt64
	err := r.db.QueryRowContext(ctx,
		`SELECT `+jobScheduleColumns+` FROM job_schedules WHERE job_name=?`, jobName).
		Scan(&s.JobName, &enabled, &s.Cron, &s.Timezone, &s.Revision, &updatedBy, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	s.Enabled = enabled != 0
	if updatedBy.Valid {
		s.UpdatedBy = &updatedBy.Int64
	}
	return &s, nil
}

func (r *scheduleRepo) List(ctx context.Context) ([]JobSchedule, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT `+jobScheduleColumns+` FROM job_schedules ORDER BY job_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []JobSchedule
	for rows.Next() {
		var s JobSchedule
		var enabled int
		var updatedBy sql.NullInt64
		if err := rows.Scan(&s.JobName, &enabled, &s.Cron, &s.Timezone, &s.Revision,
			&updatedBy, &s.UpdatedAt); err != nil {
			return nil, err
		}
		s.Enabled = enabled != 0
		if updatedBy.Valid {
			s.UpdatedBy = &updatedBy.Int64
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Upsert stores one override. The insert always starts at revision 1; an update
// keeps the stored revision and adds one. The effective revision is written
// back to s.Revision so callers can return it to the page.
func (r *scheduleRepo) Upsert(ctx context.Context, s *JobSchedule) error {
	if s == nil {
		return errors.New("store: nil job schedule")
	}
	s.JobName = strings.TrimSpace(s.JobName)
	if s.JobName == "" {
		return errors.New("store: job schedule name is empty")
	}
	s.Cron = strings.TrimSpace(s.Cron)
	if s.Cron == "" {
		return errors.New("store: job schedule cron is empty")
	}
	if len(s.Cron) > 128 {
		return fmt.Errorf("store: job schedule cron is too long (%d)", len(s.Cron))
	}
	s.Timezone = strings.TrimSpace(s.Timezone)
	if s.UpdatedAt == 0 {
		s.UpdatedAt = unixNow()
	}

	var revision int64
	err := r.db.QueryRowContext(ctx,
		`INSERT INTO job_schedules (job_name, enabled, cron, timezone, revision, updated_by, updated_at)
		 VALUES (?, ?, ?, ?, 1, ?, ?)
		 ON CONFLICT(job_name) DO UPDATE SET
		     enabled=excluded.enabled,
		     cron=excluded.cron,
		     timezone=excluded.timezone,
		     revision=job_schedules.revision + 1,
		     updated_by=excluded.updated_by,
		     updated_at=excluded.updated_at
		 RETURNING revision`,
		s.JobName, boolInt(s.Enabled), s.Cron, s.Timezone, s.UpdatedBy, s.UpdatedAt).Scan(&revision)
	if err != nil {
		return err
	}
	s.Revision = revision
	return nil
}

func (r *scheduleRepo) Delete(ctx context.Context, jobName string) error {
	_, err := r.db.ExecContext(ctx,
		`DELETE FROM job_schedules WHERE job_name=?`, strings.TrimSpace(jobName))
	return err
}
