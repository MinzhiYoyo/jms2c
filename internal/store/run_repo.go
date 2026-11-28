package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

func (r *runRepo) Create(ctx context.Context, run *Run) (int64, error) {
	res, err := r.db.ExecContext(ctx,
		`INSERT INTO runs (job_name, trigger, status, changed, created_at, started_at, finished_at, error, log) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		run.JobName, run.Trigger, run.Status, boolInt(run.Changed), run.CreatedAt, run.StartedAt, run.FinishedAt, run.Error, run.Log)
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	run.ID = id
	return id, nil
}

func (r *runRepo) SetRunning(ctx context.Context, id int64, startedAt int64) error {
	_, err := r.db.ExecContext(ctx, `UPDATE runs SET status='running', started_at=? WHERE id=?`, startedAt, id)
	return err
}

func (r *runRepo) Finish(ctx context.Context, id int64, status string, changed bool, finishedAt int64, errMsg, logText string) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE runs SET status=?, changed=?, finished_at=?, error=?, log=? WHERE id=?`,
		status, boolInt(changed), finishedAt, errMsg, logText, id)
	return err
}

func (r *runRepo) Get(ctx context.Context, id int64) (*Run, error) {
	var run Run
	var sa, fa sql.NullInt64
	err := r.db.QueryRowContext(ctx,
		`SELECT id, job_name, trigger, status, changed, created_at, started_at, finished_at, COALESCE(error,''), COALESCE(log,'') FROM runs WHERE id=?`, id).Scan(&run.ID, &run.JobName, &run.Trigger, &run.Status, &run.Changed, &run.CreatedAt, &sa, &fa, &run.Error, &run.Log)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if sa.Valid {
		run.StartedAt = &sa.Int64
	}
	if fa.Valid {
		run.FinishedAt = &fa.Int64
	}
	return &run, err
}

func (r *runRepo) List(ctx context.Context, f RunFilter) ([]Run, int, error) {
	where, args := buildRunFilter(f)
	order := ` ORDER BY created_at DESC, id DESC`
	limit := ``
	if f.Limit > 0 {
		limit = ` LIMIT ? OFFSET ?`
		args = append(args, f.Limit, f.Offset)
	}
	rows, err := r.db.QueryContext(ctx, `SELECT id, job_name, trigger, status, changed, created_at, started_at, finished_at, COALESCE(error,''), COALESCE(log,'') FROM runs`+where+order+limit, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var list []Run
	for rows.Next() {
		var run Run
		var sa, fa sql.NullInt64
		if err := rows.Scan(&run.ID, &run.JobName, &run.Trigger, &run.Status, &run.Changed, &run.CreatedAt, &sa, &fa, &run.Error, &run.Log); err != nil {
			return nil, 0, err
		}
		if sa.Valid {
			run.StartedAt = &sa.Int64
		}
		if fa.Valid {
			run.FinishedAt = &fa.Int64
		}
		list = append(list, run)
	}
	var total int
	countArgs := args
	if f.Limit > 0 {
		countArgs = args[:len(args)-2]
	}
	err = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM runs`+where, countArgs...).Scan(&total)
	return list, total, err
}

func (r *runRepo) HasActive(ctx context.Context, jobName string) (bool, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM runs
		WHERE job_name=? AND status IN ('queued','running')`, jobName).Scan(&n)
	return n > 0, err
}

func (r *runRepo) MarkInterrupted(ctx context.Context) error {
	_, err := r.db.ExecContext(ctx, `UPDATE runs SET status='failed', finished_at=unixepoch(),
		error=COALESCE(NULLIF(error,''), 'interrupted by restart') WHERE status IN ('queued','running')`)
	return err
}

func (r *runRepo) Recent(ctx context.Context, limit int) ([]Run, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT id, job_name, trigger, status, changed, created_at, started_at, finished_at, COALESCE(error,''), COALESCE(log,'') FROM runs ORDER BY created_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Run
	for rows.Next() {
		var run Run
		var sa, fa sql.NullInt64
		if err := rows.Scan(&run.ID, &run.JobName, &run.Trigger, &run.Status, &run.Changed, &run.CreatedAt, &sa, &fa, &run.Error, &run.Log); err != nil {
			return nil, err
		}
		if sa.Valid {
			run.StartedAt = &sa.Int64
		}
		if fa.Valid {
			run.FinishedAt = &fa.Int64
		}
		list = append(list, run)
	}
	return list, nil
}

func (r *runRepo) Count(ctx context.Context, status string) (int, error) {
	var c int
	var err error
	if status == "" {
		err = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM runs`).Scan(&c)
	} else {
		err = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM runs WHERE status=?`, status).Scan(&c)
	}
	return c, err
}

func buildRunFilter(f RunFilter) (string, []any) {
	var conds []string
	var args []any
	if f.JobName != "" {
		conds = append(conds, "job_name=?")
		args = append(args, f.JobName)
	}
	if f.Status != "" {
		conds = append(conds, "status=?")
		args = append(args, f.Status)
	}
	if len(conds) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}
