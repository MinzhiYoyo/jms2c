package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var ErrNotFound = errors.New("not found")

// ErrEmailConflict 表示邮箱已被其他账号占用；Web 层据此返回 409。
var ErrEmailConflict = errors.New("email already in use")

func IsUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "UNIQUE constraint failed") || strings.Contains(s, "constraint failed")
}

type Store struct {
	db *sql.DB
}

// Tx is one store transaction. It wraps either a database/sql transaction or
// a dedicated connection running BEGIN IMMEDIATE (see InTxImmediate).
type Tx struct {
	db         execer
	commitFn   func() error
	rollbackFn func() error
}

func (tx *Tx) Commit() error   { return tx.commitFn() }
func (tx *Tx) Rollback() error { return tx.rollbackFn() }

func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("mkdir: %w", err)
	}
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, fmt.Errorf("open db: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping db: %w", err)
	}
	s := &Store{db: db}
	if err := s.runMigrations(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

func (s *Store) InTx(ctx context.Context, fn func(*Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	wrapped := &Tx{
		db:         tx,
		commitFn:   tx.Commit,
		rollbackFn: tx.Rollback,
	}
	if err := fn(wrapped); err != nil {
		_ = wrapped.Rollback()
		return err
	}
	return wrapped.Commit()
}

// InTxImmediate runs fn inside a BEGIN IMMEDIATE transaction. The write lock is
// acquired before fn runs, so checks that must not race with another writer
// (for example counting active administrators) are serialized by SQLite itself.
// It uses a dedicated connection, so fn must only use the supplied Tx repos.
func (s *Store) InTxImmediate(ctx context.Context, fn func(*Tx) error) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}

	done := false
	rollback := func() error {
		if done {
			return nil
		}
		done = true
		_, err := conn.ExecContext(context.Background(), `ROLLBACK`)
		return err
	}
	wrapped := &Tx{
		db: conn,
		commitFn: func() error {
			if done {
				return nil
			}
			if _, err := conn.ExecContext(context.Background(), `COMMIT`); err != nil {
				return err
			}
			done = true
			return nil
		},
		rollbackFn: rollback,
	}
	// A failed COMMIT leaves the transaction open; make sure the connection is
	// returned to the pool without it.
	defer func() { _ = rollback() }()

	if err := fn(wrapped); err != nil {
		_ = wrapped.Rollback()
		return err
	}
	return wrapped.Commit()
}

func (s *Store) runMigrations() error {
	if _, err := s.db.Exec(schemaMigrationsTable); err != nil {
		return err
	}
	migrations, err := loadMigrations()
	if err != nil {
		return err
	}
	var version int
	_ = s.db.QueryRow(`SELECT version FROM schema_migrations ORDER BY version DESC LIMIT 1`).Scan(&version)
	for _, m := range migrations {
		if m.version <= version {
			continue
		}
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(m.sql); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %d: %w", m.version, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations(version, applied_at) VALUES (?, unixepoch())`, m.version); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration %d: %w", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %d: %w", m.version, err)
		}
	}
	return nil
}

func unixNow() int64 { return time.Now().Unix() }

func (s *Store) Users() UserRepo         { return &userRepo{s.db} }
func (s *Store) Sessions() SessionRepo   { return &sessionRepo{s.db} }
func (s *Store) Tokens() TokenRepo       { return &tokenRepo{s.db} }
func (s *Store) Artifacts() ArtifactRepo { return &artifactRepo{s.db} }
func (s *Store) Runs() RunRepo           { return &runRepo{s.db} }
func (s *Store) Downloads() DownloadRepo { return &downloadRepo{s.db} }
func (s *Store) Audit() AuditRepo        { return &auditRepo{s.db} }
func (s *Store) AuditLogs() AuditLogRepo { return &auditLogRepo{s.db} }
func (s *Store) Emails() EmailRepo       { return &emailRepo{s.db} }
func (s *Store) Geo() GeoRepo            { return &geoRepo{s.db} }
func (s *Store) Schedules() ScheduleRepo { return &scheduleRepo{s.db} }

func (tx *Tx) Users() UserRepo         { return &userRepo{tx.db} }
func (tx *Tx) Sessions() SessionRepo   { return &sessionRepo{tx.db} }
func (tx *Tx) Tokens() TokenRepo       { return &tokenRepo{tx.db} }
func (tx *Tx) Artifacts() ArtifactRepo { return &artifactRepo{tx.db} }
func (tx *Tx) Runs() RunRepo           { return &runRepo{tx.db} }
func (tx *Tx) Downloads() DownloadRepo { return &downloadRepo{tx.db} }
func (tx *Tx) Audit() AuditRepo        { return &auditRepo{tx.db} }
func (tx *Tx) AuditLogs() AuditLogRepo { return &auditLogRepo{tx.db} }
func (tx *Tx) Emails() EmailRepo       { return &emailRepo{tx.db} }
func (tx *Tx) Geo() GeoRepo            { return &geoRepo{tx.db} }
func (tx *Tx) Schedules() ScheduleRepo { return &scheduleRepo{tx.db} }

func (s *Store) Stats(ctx context.Context) (*DashboardStats, error) {
	var st DashboardStats
	row := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE deleted_at IS NULL`)
	if err := row.Scan(&st.TotalUsers); err != nil {
		return nil, err
	}
	row = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE status='active' AND deleted_at IS NULL`)
	if err := row.Scan(&st.ActiveUsers); err != nil {
		return nil, err
	}
	row = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE status='invited' AND deleted_at IS NULL`)
	if err := row.Scan(&st.InvitedUsers); err != nil {
		return nil, err
	}
	row = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE status='disabled' AND deleted_at IS NULL`)
	if err := row.Scan(&st.DisabledUsers); err != nil {
		return nil, err
	}
	row = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM download_events`)
	if err := row.Scan(&st.TotalDownloads); err != nil {
		return nil, err
	}
	row = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM email_outbox WHERE status='failed'`)
	if err := row.Scan(&st.FailedEmails); err != nil {
		return nil, err
	}
	return &st, nil
}
