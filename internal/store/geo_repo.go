package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"jms2c/internal/naming"
)

const geoAssignmentColumns = `id, job_name, node_key, country_code, seq, display_name,
	original_name, active, first_seen, last_seen, db_build, source`

const geoAssignmentDetailColumns = `id, job_name, node_key, country_code, seq, display_name,
	original_name, active, first_seen, last_seen, db_build, source,
	COALESCE(server, ''), COALESCE(port, 0), COALESCE(aliases_json, '[]'), last_run_id`

// GeoAssignmentDetail is the management view of one geo assignment. The
// embedded GeoAssignment keeps the v0.6 API intact; the extra columns are
// exposed only to the v0.7 admin service.
type GeoAssignmentDetail struct {
	GeoAssignment
	Server    string
	Port      int
	Aliases   []string
	LastRunID *int64
}

// GeoOverrideDetail is a geo override plus its audit columns.
type GeoOverrideDetail struct {
	GeoOverride
	UpdatedBy *int64
}

// GeoRenumberUpdate is one row changed by a manual renumber. The country is
// deliberately absent: renumber never changes the persisted country code.
type GeoRenumberUpdate struct {
	NodeKey     string
	Seq         int
	DisplayName string
	Aliases     []string
}

// GeoAdminRepo contains the management-only geo operations. It is separate
// from GeoRepo so the stable v0.6 interface does not grow and tests keep
// compiling unchanged.
type GeoAdminRepo interface {
	ListAssignmentDetails(ctx context.Context, jobName string, activeOnly bool) ([]GeoAssignmentDetail, error)
	GetAssignmentDetail(ctx context.Context, jobName, nodeKey string) (*GeoAssignmentDetail, error)
	GetAssignmentDetailAnyJob(ctx context.Context, nodeKey string) (*GeoAssignmentDetail, error)
	NodeKeyExists(ctx context.Context, jobName, nodeKey string) (bool, error)
	NodeKeyExistsAnyJob(ctx context.Context, nodeKey string) (bool, error)

	ListOverrideDetails(ctx context.Context, jobName string) ([]GeoOverrideDetail, error)
	GetOverrideDetail(ctx context.Context, jobName, nodeKey string) (*GeoOverrideDetail, error)
	SaveOverrideDetail(ctx context.Context, override GeoOverrideDetail) error
	DeleteOverrideReturning(ctx context.Context, jobName, nodeKey string) (*GeoOverrideDetail, error)

	// ReplacePlanDetails is the v0.7 form of GeoRepo.ReplacePlan that also
	// persists server, port, aliases and last_run_id.
	ReplacePlanDetails(ctx context.Context, jobName string, assignments []GeoAssignmentDetail) error

	ApplyRenumber(ctx context.Context, jobName string, updates []GeoRenumberUpdate, counters map[string]int) error
}

// GeoAdmin returns the management repository. It is a method on Store defined
// in this file so store.go stays untouched.
func (s *Store) GeoAdmin() GeoAdminRepo { return &geoAdminRepo{s.db} }

// GeoAdmin returns the management repository bound to the caller's
// transaction.
func (tx *Tx) GeoAdmin() GeoAdminRepo { return &geoAdminRepo{tx.db} }

type geoAdminRepo struct{ db execer }

var _ GeoAdminRepo = (*geoAdminRepo)(nil)

func (r *geoAdminRepo) ReplacePlanDetails(ctx context.Context, jobName string, assignments []GeoAssignmentDetail) error {
	return (&geoRepo{r.db}).replacePlanDetails(ctx, jobName, assignments)
}

func (r *geoAdminRepo) withTx(ctx context.Context, fn func(execer) error) error {
	switch db := r.db.(type) {
	case *sql.DB:
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if err := fn(tx); err != nil {
			_ = tx.Rollback()
			return err
		}
		return tx.Commit()
	case *sql.Tx:
		return fn(db)
	default:
		return fn(r.db)
	}
}

func (r *geoAdminRepo) ListAssignmentDetails(ctx context.Context, jobName string, activeOnly bool) ([]GeoAssignmentDetail, error) {
	query := `SELECT ` + geoAssignmentDetailColumns + ` FROM geo_assignments WHERE job_name=?`
	if activeOnly {
		query += ` AND active=1`
	}
	query += ` ORDER BY country_code, seq, node_key`
	return queryAssignmentDetails(ctx, r.db, query, strings.TrimSpace(jobName))
}

func (r *geoAdminRepo) GetAssignmentDetail(ctx context.Context, jobName, nodeKey string) (*GeoAssignmentDetail, error) {
	rows, err := queryAssignmentDetails(ctx, r.db,
		`SELECT `+geoAssignmentDetailColumns+` FROM geo_assignments
		 WHERE job_name=? AND node_key=? AND active=1 ORDER BY id DESC LIMIT 1`,
		strings.TrimSpace(jobName), strings.TrimSpace(nodeKey))
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, ErrNotFound
	}
	return &rows[0], nil
}

func (r *geoAdminRepo) GetAssignmentDetailAnyJob(ctx context.Context, nodeKey string) (*GeoAssignmentDetail, error) {
	rows, err := queryAssignmentDetails(ctx, r.db,
		`SELECT `+geoAssignmentDetailColumns+` FROM geo_assignments
		 WHERE node_key=? AND active=1 ORDER BY last_seen DESC, id DESC LIMIT 1`,
		strings.TrimSpace(nodeKey))
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, ErrNotFound
	}
	return &rows[0], nil
}

func (r *geoAdminRepo) NodeKeyExists(ctx context.Context, jobName, nodeKey string) (bool, error) {
	return rowExists(ctx, r.db,
		`SELECT 1 FROM geo_assignments WHERE job_name=? AND node_key=? LIMIT 1`,
		strings.TrimSpace(jobName), strings.TrimSpace(nodeKey))
}

func (r *geoAdminRepo) NodeKeyExistsAnyJob(ctx context.Context, nodeKey string) (bool, error) {
	return rowExists(ctx, r.db,
		`SELECT 1 FROM geo_assignments WHERE node_key=? LIMIT 1`,
		strings.TrimSpace(nodeKey))
}

func rowExists(ctx context.Context, db execer, query string, args ...any) (bool, error) {
	var one int
	err := db.QueryRowContext(ctx, query, args...).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func queryAssignmentDetails(ctx context.Context, db execer, query string, args ...any) ([]GeoAssignmentDetail, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []GeoAssignmentDetail
	for rows.Next() {
		var detail GeoAssignmentDetail
		var active int
		var aliasesJSON string
		var lastRunID sql.NullInt64
		if err := rows.Scan(
			&detail.ID, &detail.JobName, &detail.NodeKey, &detail.CountryCode, &detail.Seq,
			&detail.DisplayName, &detail.OriginalName, &active, &detail.FirstSeen,
			&detail.LastSeen, &detail.DBBuild, &detail.Source, &detail.Server,
			&detail.Port, &aliasesJSON, &lastRunID); err != nil {
			return nil, err
		}
		detail.Active = active != 0
		if lastRunID.Valid {
			value := lastRunID.Int64
			detail.LastRunID = &value
		}
		aliases, err := naming.DecodeAliases(aliasesJSON)
		if err != nil {
			return nil, fmt.Errorf("store: decode geo aliases for %s/%s: %w", detail.JobName, detail.NodeKey, err)
		}
		detail.Aliases = aliases
		out = append(out, detail)
	}
	return out, rows.Err()
}

func (r *geoRepo) ListActive(ctx context.Context, jobName string) ([]GeoAssignment, error) {
	return r.listAssignments(ctx,
		`SELECT `+geoAssignmentColumns+` FROM geo_assignments
		 WHERE job_name=? AND active=1
		 ORDER BY country_code, seq, node_key`, strings.TrimSpace(jobName))
}

func (r *geoRepo) ListHistory(ctx context.Context, jobName string) ([]GeoAssignment, error) {
	return r.listAssignments(ctx,
		`SELECT `+geoAssignmentColumns+` FROM geo_assignments
		 WHERE job_name=?
		 ORDER BY country_code, seq, id`, strings.TrimSpace(jobName))
}

func (r *geoRepo) listAssignments(ctx context.Context, query string, args ...any) ([]GeoAssignment, error) {
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []GeoAssignment
	for rows.Next() {
		var a GeoAssignment
		var active int
		if err := rows.Scan(&a.ID, &a.JobName, &a.NodeKey, &a.CountryCode, &a.Seq,
			&a.DisplayName, &a.OriginalName, &active, &a.FirstSeen, &a.LastSeen,
			&a.DBBuild, &a.Source); err != nil {
			return nil, err
		}
		a.Active = active != 0
		out = append(out, a)
	}
	return out, rows.Err()
}

// ReplacePlan applies a complete naming plan atomically. Every currently
// active row is deactivated first, then active plan rows are matched on the
// exact (node, country, sequence) slot and updated or inserted. Inactive plan
// rows are history: they are inserted once and never rewritten.
func (r *geoRepo) ReplacePlan(ctx context.Context, jobName string, assignments []GeoAssignment) error {
	details := make([]GeoAssignmentDetail, len(assignments))
	for i := range assignments {
		details[i].GeoAssignment = assignments[i]
	}
	return r.replacePlanDetails(ctx, jobName, details)
}

// ReplacePlanDetails is ReplacePlan with the v0.7 management columns. The job
// enricher uses it to persist server, port, aliases and the last run id.
func (r *geoRepo) ReplacePlanDetails(ctx context.Context, jobName string, assignments []GeoAssignmentDetail) error {
	return r.replacePlanDetails(ctx, jobName, assignments)
}

func (r *geoRepo) replacePlanDetails(ctx context.Context, jobName string, assignments []GeoAssignmentDetail) error {
	jobName = strings.TrimSpace(jobName)
	if jobName == "" {
		return errors.New("store: geo job name is empty")
	}

	// Validate before opening the transaction so a bad plan cannot even
	// partially deactivate the stored one.
	seenRows := make(map[string]struct{}, len(assignments))
	activeNodes := make(map[string]struct{}, len(assignments))
	activeSeqs := make(map[string]struct{}, len(assignments))
	for i := range assignments {
		a := &assignments[i]
		a.JobName = strings.TrimSpace(a.JobName)
		a.NodeKey = strings.TrimSpace(a.NodeKey)
		a.CountryCode = strings.TrimSpace(a.CountryCode)
		a.Server = strings.TrimSpace(a.Server)
		a.Aliases = naming.MergeAliases(a.Aliases, nil, a.DisplayName)
		if a.NodeKey == "" {
			return fmt.Errorf("store: geo assignment %d has an empty node key", i)
		}
		if a.CountryCode == "" {
			return fmt.Errorf("store: geo assignment %d has an empty country code", i)
		}
		if a.Seq <= 0 {
			return fmt.Errorf("store: geo assignment %d has invalid sequence %d", i, a.Seq)
		}
		if a.Port < 0 {
			return fmt.Errorf("store: geo assignment %d has invalid port %d", i, a.Port)
		}
		if a.LastRunID != nil && *a.LastRunID <= 0 {
			return fmt.Errorf("store: geo assignment %d has invalid last run id %d", i, *a.LastRunID)
		}
		if a.JobName != "" && a.JobName != jobName {
			return fmt.Errorf("store: geo assignment %d belongs to job %q, want %q", i, a.JobName, jobName)
		}
		a.JobName = jobName

		exact := a.NodeKey + "\x00" + a.CountryCode + "\x00" + strconv.Itoa(a.Seq)
		if _, ok := seenRows[exact]; ok {
			return fmt.Errorf("store: duplicate geo assignment %s/%s/%d", jobName, a.CountryCode, a.Seq)
		}
		seenRows[exact] = struct{}{}
		if !a.Active {
			continue
		}
		if _, ok := activeNodes[a.NodeKey]; ok {
			return fmt.Errorf("store: node %q is active twice in the geo plan", a.NodeKey)
		}
		activeNodes[a.NodeKey] = struct{}{}
		seqKey := a.CountryCode + "\x00" + strconv.Itoa(a.Seq)
		if _, ok := activeSeqs[seqKey]; ok {
			return fmt.Errorf("store: sequence %s/%d is active twice in the geo plan", a.CountryCode, a.Seq)
		}
		activeSeqs[seqKey] = struct{}{}
	}

	return r.withTx(ctx, func(db execer) error {
		if _, err := db.ExecContext(ctx,
			`UPDATE geo_assignments SET active=0 WHERE job_name=? AND active=1`, jobName); err != nil {
			return fmt.Errorf("store: deactivate geo plan: %w", err)
		}
		now := unixNow()
		for _, a := range assignments {
			if !a.Active {
				continue
			}
			if err := upsertActiveGeoAssignment(ctx, db, jobName, a, now); err != nil {
				return err
			}
		}
		for _, a := range assignments {
			if a.Active {
				continue
			}
			if err := insertGeoHistory(ctx, db, jobName, a, now); err != nil {
				return err
			}
		}
		return nil
	})
}

func upsertActiveGeoAssignment(ctx context.Context, db execer, jobName string, a GeoAssignmentDetail, now int64) error {
	firstSeen, lastSeen := geoSeenTimes(a.GeoAssignment, now)
	aliases, err := naming.EncodeAliases(a.Aliases)
	if err != nil {
		return fmt.Errorf("store: encode geo aliases for %s: %w", a.NodeKey, err)
	}
	var id int64
	err = db.QueryRowContext(ctx,
		`SELECT id FROM geo_assignments
		 WHERE job_name=? AND node_key=? AND country_code=? AND seq=?
		 ORDER BY id DESC LIMIT 1`,
		jobName, a.NodeKey, a.CountryCode, a.Seq).Scan(&id)
	switch {
	case err == nil:
		if _, err := db.ExecContext(ctx,
			`UPDATE geo_assignments
			 SET display_name=?, original_name=?, active=1, last_seen=?, db_build=?, source=?,
			     server=CASE WHEN ?='' THEN server ELSE ? END,
			     port=CASE WHEN ?=0 THEN port ELSE ? END,
			     aliases_json=CASE WHEN ?='[]' AND aliases_json<>'[]' THEN aliases_json ELSE ? END,
			     last_run_id=COALESCE(?, last_run_id)
			 WHERE id=?`,
			a.DisplayName, a.OriginalName, lastSeen, a.DBBuild, a.Source,
			a.Server, a.Server, a.Port, a.Port, aliases, aliases,
			geoNullIntPtr(a.LastRunID), id); err != nil {
			return fmt.Errorf("store: activate geo assignment %s/%d: %w", a.CountryCode, a.Seq, err)
		}
		return nil
	case errors.Is(err, sql.ErrNoRows):
		if _, err := db.ExecContext(ctx,
			`INSERT INTO geo_assignments
			 (job_name, node_key, country_code, seq, display_name, original_name,
			  active, first_seen, last_seen, db_build, source,
			  server, port, aliases_json, last_run_id)
			 VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)`,
			jobName, a.NodeKey, a.CountryCode, a.Seq, a.DisplayName, a.OriginalName,
			firstSeen, lastSeen, a.DBBuild, a.Source,
			a.Server, a.Port, aliases, geoNullIntPtr(a.LastRunID)); err != nil {
			return fmt.Errorf("store: insert geo assignment %s/%d: %w", a.CountryCode, a.Seq, err)
		}
		return nil
	default:
		return fmt.Errorf("store: read geo assignment %s/%d: %w", a.CountryCode, a.Seq, err)
	}
}

func insertGeoHistory(ctx context.Context, db execer, jobName string, a GeoAssignmentDetail, now int64) error {
	firstSeen, lastSeen := geoSeenTimes(a.GeoAssignment, now)
	aliases, err := naming.EncodeAliases(a.Aliases)
	if err != nil {
		return fmt.Errorf("store: encode geo aliases for %s: %w", a.NodeKey, err)
	}
	var id int64
	err = db.QueryRowContext(ctx,
		`SELECT id FROM geo_assignments
		 WHERE job_name=? AND node_key=? AND country_code=? AND seq=?
		 ORDER BY id DESC LIMIT 1`,
		jobName, a.NodeKey, a.CountryCode, a.Seq).Scan(&id)
	switch {
	case err == nil:
		// The exact slot is already present. It was deactivated by the plan
		// pass above, and historical display names are deliberately kept.
		return nil
	case !errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("store: read geo history %s/%d: %w", a.CountryCode, a.Seq, err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO geo_assignments
		 (job_name, node_key, country_code, seq, display_name, original_name,
		  active, first_seen, last_seen, db_build, source,
		  server, port, aliases_json, last_run_id)
		 VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?)`,
		jobName, a.NodeKey, a.CountryCode, a.Seq, a.DisplayName, a.OriginalName,
		firstSeen, lastSeen, a.DBBuild, a.Source,
		a.Server, a.Port, aliases, geoNullIntPtr(a.LastRunID)); err != nil {
		return fmt.Errorf("store: insert geo history %s/%d: %w", a.CountryCode, a.Seq, err)
	}
	return nil
}

func geoNullIntPtr(value *int64) any {
	if value == nil || *value <= 0 {
		return nil
	}
	return *value
}

func geoSeenTimes(a GeoAssignment, now int64) (first, last int64) {
	last = a.LastSeen
	if last <= 0 {
		last = now
	}
	first = a.FirstSeen
	if first <= 0 {
		first = last
	}
	return first, last
}

// withTx runs fn in a transaction when the repo is bound to a *sql.DB. A repo
// bound to an existing transaction reuses it so Tx.Geo() composes with the
// caller's transaction.
func (r *geoRepo) withTx(ctx context.Context, fn func(execer) error) error {
	switch db := r.db.(type) {
	case *sql.DB:
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if err := fn(tx); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("store: commit geo plan: %w", err)
		}
		return nil
	case *sql.Tx:
		return fn(db)
	default:
		return fn(r.db)
	}
}

func (r *geoRepo) NextSeq(ctx context.Context, jobName, countryCode string) (int, error) {
	jobName = strings.TrimSpace(jobName)
	countryCode = strings.TrimSpace(countryCode)
	if jobName == "" || countryCode == "" {
		return 0, errors.New("store: geo sequence counter needs a job and country")
	}
	var next int
	err := r.db.QueryRowContext(ctx,
		`SELECT next_seq FROM geo_seq_counters WHERE job_name=? AND country_code=?`,
		jobName, countryCode).Scan(&next)
	if errors.Is(err, sql.ErrNoRows) {
		return 1, nil
	}
	if err != nil {
		return 0, err
	}
	if next < 1 {
		return 1, nil
	}
	return next, nil
}

func (r *geoRepo) SetNextSeq(ctx context.Context, jobName, countryCode string, next int) error {
	jobName = strings.TrimSpace(jobName)
	countryCode = strings.TrimSpace(countryCode)
	if jobName == "" || countryCode == "" {
		return errors.New("store: geo sequence counter needs a job and country")
	}
	if next < 1 {
		return fmt.Errorf("store: geo sequence counter must start at 1, got %d", next)
	}
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO geo_seq_counters(job_name, country_code, next_seq) VALUES (?, ?, ?)
		 ON CONFLICT(job_name, country_code) DO UPDATE SET next_seq=excluded.next_seq`,
		jobName, countryCode, next)
	return err
}

func (r *geoRepo) GetCache(ctx context.Context, ip string) (*GeoCacheEntry, error) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return nil, errors.New("store: geo cache ip is empty")
	}
	var entry GeoCacheEntry
	var country, source sql.NullString
	var dbBuild, checkedAt sql.NullInt64
	err := r.db.QueryRowContext(ctx,
		`SELECT country_code, source, db_build, checked_at FROM geo_cache WHERE ip=?`, ip).
		Scan(&country, &source, &dbBuild, &checkedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	entry.IP = ip
	entry.CountryCode = country.String
	entry.Source = source.String
	entry.DBBuild = dbBuild.Int64
	entry.CheckedAt = checkedAt.Int64
	return &entry, nil
}

func (r *geoRepo) SetCache(ctx context.Context, entry GeoCacheEntry) error {
	entry.IP = strings.TrimSpace(entry.IP)
	if entry.IP == "" {
		return errors.New("store: geo cache ip is empty")
	}
	if entry.CheckedAt <= 0 {
		entry.CheckedAt = unixNow()
	}
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO geo_cache(ip, country_code, source, db_build, checked_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(ip) DO UPDATE SET
		   country_code=excluded.country_code,
		   source=excluded.source,
		   db_build=excluded.db_build,
		   checked_at=excluded.checked_at`,
		entry.IP, geoNullString(entry.CountryCode), geoNullString(entry.Source),
		geoNullInt(entry.DBBuild), entry.CheckedAt)
	return err
}

func (r *geoRepo) GetDNSCache(ctx context.Context, host string) (*GeoDNSEntry, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, errors.New("store: geo dns host is empty")
	}
	var entry GeoDNSEntry
	var ips, selected, country sql.NullString
	var multi sql.NullInt64
	var resolvedAt, lastOKAt sql.NullInt64
	err := r.db.QueryRowContext(ctx,
		`SELECT ips, selected_ip, country_code, multi, resolved_at, last_ok_at
		 FROM geo_dns_cache WHERE host=?`, host).
		Scan(&ips, &selected, &country, &multi, &resolvedAt, &lastOKAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	entry.Host = host
	entry.SelectedIP = selected.String
	entry.CountryCode = country.String
	entry.Multi = multi.Int64 != 0
	entry.ResolvedAt = resolvedAt.Int64
	entry.LastOKAt = lastOKAt.Int64
	if ips.String != "" {
		if err := json.Unmarshal([]byte(ips.String), &entry.IPs); err != nil {
			return nil, fmt.Errorf("store: decode geo dns ips for %q: %w", host, err)
		}
	}
	return &entry, nil
}

func (r *geoRepo) SetDNSCache(ctx context.Context, entry GeoDNSEntry) error {
	entry.Host = strings.TrimSpace(entry.Host)
	if entry.Host == "" {
		return errors.New("store: geo dns host is empty")
	}
	if entry.ResolvedAt <= 0 {
		entry.ResolvedAt = unixNow()
	}
	ips := ""
	if len(entry.IPs) > 0 {
		encoded, err := json.Marshal(entry.IPs)
		if err != nil {
			return fmt.Errorf("store: encode geo dns ips for %q: %w", entry.Host, err)
		}
		ips = string(encoded)
	}
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO geo_dns_cache(host, ips, selected_ip, country_code, multi, resolved_at, last_ok_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(host) DO UPDATE SET
		   ips=excluded.ips,
		   selected_ip=excluded.selected_ip,
		   country_code=excluded.country_code,
		   multi=excluded.multi,
		   resolved_at=excluded.resolved_at,
		   last_ok_at=excluded.last_ok_at`,
		entry.Host, geoNullString(ips), geoNullString(entry.SelectedIP),
		geoNullString(entry.CountryCode), boolInt(entry.Multi), entry.ResolvedAt,
		geoNullInt(entry.LastOKAt))
	return err
}

func (r *geoRepo) DeleteDNSCache(ctx context.Context, host string) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return errors.New("store: geo dns host is empty")
	}
	_, err := r.db.ExecContext(ctx, `DELETE FROM geo_dns_cache WHERE host=?`, host)
	return err
}

// ListOverrides returns overrides that apply to a job. Job-specific rows
// shadow global rows for the same node key. An empty jobName lists every row;
// "*" lists only global rows.
func (r *geoRepo) ListOverrides(ctx context.Context, jobName string) ([]GeoOverride, error) {
	jobName = strings.TrimSpace(jobName)
	var query string
	var args []any
	switch jobName {
	case "":
		query = `SELECT job_name, node_key, country_code, COALESCE(note, ''), updated_at
		         FROM geo_overrides ORDER BY job_name, node_key`
	case "*":
		query = `SELECT job_name, node_key, country_code, COALESCE(note, ''), updated_at
		         FROM geo_overrides WHERE job_name='*' ORDER BY node_key`
	default:
		query = `SELECT o.job_name, o.node_key, o.country_code, COALESCE(o.note, ''), o.updated_at
		         FROM geo_overrides AS o
		         WHERE o.job_name = ?
		            OR (o.job_name = '*' AND NOT EXISTS (
		                  SELECT 1 FROM geo_overrides AS s
		                  WHERE s.job_name = ? AND s.node_key = o.node_key))
		         ORDER BY o.node_key`
		args = []any{jobName, jobName}
	}
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GeoOverride
	for rows.Next() {
		var o GeoOverride
		if err := rows.Scan(&o.JobName, &o.NodeKey, &o.CountryCode, &o.Note, &o.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (r *geoRepo) SaveOverride(ctx context.Context, override GeoOverride) error {
	override.JobName = strings.TrimSpace(override.JobName)
	override.NodeKey = strings.TrimSpace(override.NodeKey)
	override.CountryCode = strings.TrimSpace(override.CountryCode)
	if override.JobName == "" || override.NodeKey == "" {
		return errors.New("store: geo override needs a job and node key")
	}
	if override.CountryCode == "" {
		return errors.New("store: geo override needs a country code")
	}
	if override.UpdatedAt <= 0 {
		override.UpdatedAt = unixNow()
	}
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO geo_overrides(job_name, node_key, country_code, note, updated_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(job_name, node_key) DO UPDATE SET
		   country_code=excluded.country_code,
		   note=excluded.note,
		   updated_at=excluded.updated_at`,
		override.JobName, override.NodeKey, override.CountryCode,
		geoNullString(override.Note), override.UpdatedAt)
	return err
}

func (r *geoRepo) DeleteOverride(ctx context.Context, jobName, nodeKey string) error {
	jobName = strings.TrimSpace(jobName)
	nodeKey = strings.TrimSpace(nodeKey)
	if jobName == "" || nodeKey == "" {
		return errors.New("store: geo override needs a job and node key")
	}
	_, err := r.db.ExecContext(ctx,
		`DELETE FROM geo_overrides WHERE job_name=? AND node_key=?`, jobName, nodeKey)
	return err
}

const geoOverrideDetailColumns = `job_name, node_key, country_code,
	COALESCE(note, ''), updated_at, updated_by`

func (r *geoAdminRepo) ListOverrideDetails(ctx context.Context, jobName string) ([]GeoOverrideDetail, error) {
	jobName = strings.TrimSpace(jobName)
	var query string
	var args []any
	switch jobName {
	case "":
		query = `SELECT ` + geoOverrideDetailColumns + `
		         FROM geo_overrides ORDER BY job_name, node_key`
	case "*":
		query = `SELECT ` + geoOverrideDetailColumns + `
		         FROM geo_overrides WHERE job_name='*' ORDER BY node_key`
	default:
		query = `SELECT o.job_name, o.node_key, o.country_code, COALESCE(o.note, ''),
		                o.updated_at, o.updated_by
		         FROM geo_overrides AS o
		         WHERE o.job_name = ?
		            OR (o.job_name = '*' AND NOT EXISTS (
		                  SELECT 1 FROM geo_overrides AS s
		                  WHERE s.job_name = ? AND s.node_key = o.node_key))
		         ORDER BY o.node_key`
		args = []any{jobName, jobName}
	}
	return queryOverrideDetails(ctx, r.db, query, args...)
}

func (r *geoAdminRepo) GetOverrideDetail(ctx context.Context, jobName, nodeKey string) (*GeoOverrideDetail, error) {
	rows, err := queryOverrideDetails(ctx, r.db,
		`SELECT `+geoOverrideDetailColumns+` FROM geo_overrides
		 WHERE job_name=? AND node_key=?`,
		strings.TrimSpace(jobName), strings.TrimSpace(nodeKey))
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, ErrNotFound
	}
	return &rows[0], nil
}

func (r *geoAdminRepo) SaveOverrideDetail(ctx context.Context, override GeoOverrideDetail) error {
	override.JobName = strings.TrimSpace(override.JobName)
	override.NodeKey = strings.TrimSpace(override.NodeKey)
	override.CountryCode = strings.TrimSpace(override.CountryCode)
	if override.JobName == "" || override.NodeKey == "" {
		return errors.New("store: geo override needs a job and node key")
	}
	if override.CountryCode == "" {
		return errors.New("store: geo override needs a country code")
	}
	if override.UpdatedAt <= 0 {
		override.UpdatedAt = unixNow()
	}
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO geo_overrides(job_name, node_key, country_code, note, updated_at, updated_by)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(job_name, node_key) DO UPDATE SET
		   country_code=excluded.country_code,
		   note=excluded.note,
		   updated_at=excluded.updated_at,
		   updated_by=excluded.updated_by`,
		override.JobName, override.NodeKey, override.CountryCode, override.Note,
		override.UpdatedAt, geoNullIntPtr(override.UpdatedBy))
	return err
}

// DeleteOverrideReturning removes one override and returns the previous row so
// the caller can write an audit event with the deleted value. A missing row
// returns ErrNotFound and changes nothing.
func (r *geoAdminRepo) DeleteOverrideReturning(ctx context.Context, jobName, nodeKey string) (*GeoOverrideDetail, error) {
	jobName = strings.TrimSpace(jobName)
	nodeKey = strings.TrimSpace(nodeKey)
	if jobName == "" || nodeKey == "" {
		return nil, errors.New("store: geo override needs a job and node key")
	}
	var previous *GeoOverrideDetail
	err := r.withTx(ctx, func(db execer) error {
		rows, err := queryOverrideDetails(ctx, db,
			`SELECT `+geoOverrideDetailColumns+` FROM geo_overrides
			 WHERE job_name=? AND node_key=?`, jobName, nodeKey)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return ErrNotFound
		}
		previous = &rows[0]
		_, err = db.ExecContext(ctx,
			`DELETE FROM geo_overrides WHERE job_name=? AND node_key=?`, jobName, nodeKey)
		return err
	})
	if err != nil {
		return nil, err
	}
	return previous, nil
}

// ApplyRenumber rewrites sequences and display names for active assignments in
// one transaction. Sequences first move to unique negative placeholders so the
// partial unique index on (job_name, country_code, seq) is never violated.
func (r *geoAdminRepo) ApplyRenumber(ctx context.Context, jobName string, updates []GeoRenumberUpdate, counters map[string]int) error {
	jobName = strings.TrimSpace(jobName)
	if jobName == "" {
		return errors.New("store: geo renumber needs a job")
	}
	type preparedUpdate struct {
		GeoRenumberUpdate
		aliasesJSON string
	}
	prepared := make([]preparedUpdate, 0, len(updates))
	for i, update := range updates {
		update.NodeKey = strings.TrimSpace(update.NodeKey)
		if update.NodeKey == "" {
			return fmt.Errorf("store: renumber update %d has an empty node key", i)
		}
		if update.Seq <= 0 {
			return fmt.Errorf("store: renumber update %d has invalid sequence %d", i, update.Seq)
		}
		aliasesJSON, err := naming.EncodeAliases(update.Aliases)
		if err != nil {
			return fmt.Errorf("store: encode renumber aliases for %s: %w", update.NodeKey, err)
		}
		prepared = append(prepared, preparedUpdate{GeoRenumberUpdate: update, aliasesJSON: aliasesJSON})
	}

	return r.withTx(ctx, func(db execer) error {
		for i, update := range prepared {
			result, err := db.ExecContext(ctx,
				`UPDATE geo_assignments SET seq=? WHERE job_name=? AND node_key=? AND active=1`,
				-(i + 1), jobName, update.NodeKey)
			if err != nil {
				return fmt.Errorf("store: stage geo renumber %s: %w", update.NodeKey, err)
			}
			if err := requireOneRow(result, "stage", update.NodeKey); err != nil {
				return err
			}
		}
		for _, update := range prepared {
			result, err := db.ExecContext(ctx,
				`UPDATE geo_assignments
				 SET seq=?, display_name=?, aliases_json=?
				 WHERE job_name=? AND node_key=? AND active=1`,
				update.Seq, update.DisplayName, update.aliasesJSON, jobName, update.NodeKey)
			if err != nil {
				return fmt.Errorf("store: apply geo renumber %s: %w", update.NodeKey, err)
			}
			if err := requireOneRow(result, "apply", update.NodeKey); err != nil {
				return err
			}
		}
		for countryCode, next := range counters {
			if next < 1 {
				return fmt.Errorf("store: geo counter for %s must start at 1, got %d", countryCode, next)
			}
			if code := naming.NormalizeCountryCode(countryCode); code != "" {
				countryCode = code
			}
			if _, err := db.ExecContext(ctx,
				`INSERT INTO geo_seq_counters(job_name, country_code, next_seq) VALUES (?, ?, ?)
				 ON CONFLICT(job_name, country_code) DO UPDATE SET next_seq=excluded.next_seq`,
				jobName, countryCode, next); err != nil {
				return fmt.Errorf("store: update geo counter %s: %w", countryCode, err)
			}
		}
		return nil
	})
}

func requireOneRow(result sql.Result, action, nodeKey string) error {
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: %s geo renumber %s: %w", action, nodeKey, err)
	}
	if affected != 1 {
		return fmt.Errorf("store: %s geo renumber %s: affected %d active rows", action, nodeKey, affected)
	}
	return nil
}

func queryOverrideDetails(ctx context.Context, db execer, query string, args ...any) ([]GeoOverrideDetail, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GeoOverrideDetail
	for rows.Next() {
		var override GeoOverrideDetail
		var updatedBy sql.NullInt64
		if err := rows.Scan(&override.JobName, &override.NodeKey, &override.CountryCode,
			&override.Note, &override.UpdatedAt, &updatedBy); err != nil {
			return nil, err
		}
		if updatedBy.Valid {
			value := updatedBy.Int64
			override.UpdatedBy = &value
		}
		out = append(out, override)
	}
	return out, rows.Err()
}

func geoNullString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func geoNullInt(value int64) any {
	if value == 0 {
		return nil
	}
	return value
}
