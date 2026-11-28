package store

import (
	"context"
	"database/sql"
)

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type userRepo struct{ db execer }
type sessionRepo struct{ db execer }
type tokenRepo struct{ db execer }
type artifactRepo struct{ db execer }
type runRepo struct{ db execer }
type downloadRepo struct{ db execer }
type auditRepo struct{ db execer }
type auditLogRepo struct{ db execer }
type emailRepo struct{ db execer }
type geoRepo struct{ db execer }
type scheduleRepo struct{ db execer }

var _ execer = (*sql.DB)(nil)
var _ execer = (*sql.Tx)(nil)
