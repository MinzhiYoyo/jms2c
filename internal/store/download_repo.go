package store

import (
	"context"
	"database/sql"
	"sort"
	"strings"
	"time"
)

func (r *downloadRepo) Insert(ctx context.Context, d *DownloadEvent) error {
	res, err := r.db.ExecContext(ctx,
		`INSERT INTO download_events (
			user_id, artifact_id, artifact_slug, version_id, request_host, request_path,
			ip_hash, ip_raw, ip_source, user_agent, accept_language, referer,
			method, protocol, device_type, os_name, os_version, client_name,
			client_version, browser_name, browser_version, request_id, reason,
			status, bytes, duration_ms, extra_json, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.UserID, d.ArtifactID, d.ArtifactSlug, d.VersionID, d.RequestHost, d.RequestPath,
		d.IPHash, d.IPRaw, d.IPSource, d.UserAgent, d.AcceptLanguage, d.Referer,
		d.Method, d.Protocol, d.DeviceType, d.OSName, d.OSVersion, d.ClientName,
		d.ClientVersion, d.BrowserName, d.BrowserVersion, d.RequestID, d.Reason,
		d.Status, d.Bytes, d.DurationMs, d.ExtraJSON, d.CreatedAt)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	d.ID = id
	return nil
}

func (r *downloadRepo) List(ctx context.Context, f DownloadFilter) ([]DownloadEvent, int, error) {
	where, args := buildDownloadFilter(f)
	order := ` ORDER BY created_at DESC, id DESC`
	limit := ``
	if f.Limit > 0 {
		limit = ` LIMIT ? OFFSET ?`
		args = append(args, f.Limit, f.Offset)
	}
	rows, err := r.db.QueryContext(ctx, downloadCols+` FROM download_events`+where+order+limit, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var list []DownloadEvent
	for rows.Next() {
		d, err := scanDownload(rows)
		if err != nil {
			return nil, 0, err
		}
		list = append(list, *d)
	}
	var total int
	countArgs := args
	if f.Limit > 0 {
		countArgs = args[:len(args)-2]
	}
	err = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM download_events`+where, countArgs...).Scan(&total)
	return list, total, err
}

func (r *downloadRepo) ListByUser(ctx context.Context, userID int64, limit, offset int) ([]DownloadEvent, int, error) {
	return r.List(ctx, DownloadFilter{UserID: userID, Limit: limit, Offset: offset})
}

func (r *downloadRepo) CountByUser(ctx context.Context, userID int64) (count int, bytes int64, err error) {
	err = r.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(bytes),0) FROM download_events WHERE user_id=?`, userID).Scan(&count, &bytes)
	return
}

func (r *downloadRepo) CountAll(ctx context.Context) (int, error) {
	var c int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM download_events`).Scan(&c)
	return c, err
}

func (r *downloadRepo) CountSince(ctx context.Context, userID *int64, since int64) (int, error) {
	q := `SELECT COUNT(*) FROM download_events WHERE created_at >= ?`
	args := []any{since}
	if userID != nil {
		q += ` AND user_id=?`
		args = append(args, *userID)
	}
	var count int
	err := r.db.QueryRowContext(ctx, q, args...).Scan(&count)
	return count, err
}

func (r *downloadRepo) CountErrorsSince(ctx context.Context, since int64) (int, error) {
	var count int
	err := r.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM download_events WHERE status >= 400 AND created_at >= ?`,
		since).Scan(&count)
	return count, err
}

func (r *downloadRepo) ArtifactStats(ctx context.Context, userID *int64) ([]ArtifactDownloadStat, error) {
	q := `SELECT artifact_slug, COUNT(*), COALESCE(SUM(bytes),0), MAX(created_at) FROM download_events`
	args := []any{}
	if userID != nil {
		q += ` WHERE user_id=?`
		args = append(args, *userID)
	}
	q += ` GROUP BY artifact_slug ORDER BY artifact_slug`
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []ArtifactDownloadStat
	for rows.Next() {
		var st ArtifactDownloadStat
		var last sql.NullInt64
		if err := rows.Scan(&st.ArtifactSlug, &st.Count, &st.Bytes, &last); err != nil {
			return nil, err
		}
		st.LastAt = nullInt64Ptr(last)
		list = append(list, st)
	}
	return list, nil
}

func (r *downloadRepo) DailyCounts(ctx context.Context, userID *int64, since int64, loc *time.Location) ([]DailyCount, error) {
	// created_at is stored as a UTC unix timestamp. Group by the calendar day in
	// the configured timezone instead of SQLite's UTC date() so that the trend
	// matches the dashboard windows. A nil location falls back to time.Local.
	if loc == nil {
		loc = time.Local
	}
	q := `SELECT created_at FROM download_events WHERE created_at >= ?`
	args := []any{since}
	if userID != nil {
		q += ` AND user_id=?`
		args = append(args, *userID)
	}
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	counts := make(map[string]int)
	for rows.Next() {
		var ts int64
		if err := rows.Scan(&ts); err != nil {
			return nil, err
		}
		day := time.Unix(ts, 0).In(loc).Format("2006-01-02")
		counts[day]++
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	days := make([]string, 0, len(counts))
	for day := range counts {
		days = append(days, day)
	}
	sort.Strings(days)

	list := make([]DailyCount, 0, len(days))
	for _, day := range days {
		list = append(list, DailyCount{Date: day, Count: counts[day]})
	}
	return list, nil
}

func (r *downloadRepo) DeleteOld(ctx context.Context, before int64) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM download_events WHERE created_at < ?`, before)
	return err
}

// downloadCols selects every audit column. COALESCE keeps rows written before
// migration 0002 (where the new columns are NULL) scannable into plain strings.
var downloadCols = `SELECT
	id, user_id, artifact_id,
	COALESCE(artifact_slug, '') AS artifact_slug,
	version_id,
	COALESCE(request_host, '') AS request_host,
	COALESCE(request_path, '') AS request_path,
	COALESCE(ip_hash, '') AS ip_hash,
	COALESCE(ip_raw, '') AS ip_raw,
	COALESCE(ip_source, '') AS ip_source,
	COALESCE(user_agent, '') AS user_agent,
	COALESCE(accept_language, '') AS accept_language,
	COALESCE(referer, '') AS referer,
	COALESCE(method, '') AS method,
	COALESCE(protocol, '') AS protocol,
	COALESCE(device_type, '') AS device_type,
	COALESCE(os_name, '') AS os_name,
	COALESCE(os_version, '') AS os_version,
	COALESCE(client_name, '') AS client_name,
	COALESCE(client_version, '') AS client_version,
	COALESCE(browser_name, '') AS browser_name,
	COALESCE(browser_version, '') AS browser_version,
	COALESCE(request_id, '') AS request_id,
	COALESCE(reason, '') AS reason,
	status, bytes, duration_ms,
	COALESCE(extra_json, '') AS extra_json,
	created_at`

func scanDownload(rows *sql.Rows) (*DownloadEvent, error) {
	var d DownloadEvent
	var uid, aid, vid, b, dm sql.NullInt64
	err := rows.Scan(
		&d.ID, &uid, &aid, &d.ArtifactSlug, &vid,
		&d.RequestHost, &d.RequestPath, &d.IPHash, &d.IPRaw, &d.IPSource,
		&d.UserAgent, &d.AcceptLanguage, &d.Referer, &d.Method, &d.Protocol,
		&d.DeviceType, &d.OSName, &d.OSVersion, &d.ClientName, &d.ClientVersion,
		&d.BrowserName, &d.BrowserVersion, &d.RequestID, &d.Reason,
		&d.Status, &b, &dm, &d.ExtraJSON, &d.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	if uid.Valid {
		d.UserID = &uid.Int64
	}
	if aid.Valid {
		d.ArtifactID = &aid.Int64
	}
	if vid.Valid {
		d.VersionID = &vid.Int64
	}
	if b.Valid {
		d.Bytes = &b.Int64
	}
	if dm.Valid {
		d.DurationMs = &dm.Int64
	}
	return &d, nil
}

func buildDownloadFilter(f DownloadFilter) (string, []any) {
	var conds []string
	var args []any
	if f.UserID != 0 {
		conds = append(conds, "user_id=?")
		args = append(args, f.UserID)
	}
	if f.ArtifactSlug != "" {
		conds = append(conds, "artifact_slug=?")
		args = append(args, f.ArtifactSlug)
	}
	if ip := strings.TrimSpace(f.IP); ip != "" {
		conds = append(conds, "(ip_hash=? OR ip_raw=?)")
		args = append(args, ip, ip)
	}
	if client := strings.TrimSpace(f.Client); client != "" {
		like := "%" + strings.ToLower(client) + "%"
		// Match parsed columns only; user_agent stays out of list filters.
		conds = append(conds, "(LOWER(client_name) LIKE ? OR LOWER(os_name) LIKE ? OR LOWER(browser_name) LIKE ?)")
		args = append(args, like, like, like)
	}
	if reason := strings.TrimSpace(f.Reason); reason != "" {
		conds = append(conds, "reason=?")
		args = append(args, reason)
	}
	if device := strings.TrimSpace(f.DeviceType); device != "" {
		conds = append(conds, "device_type=?")
		args = append(args, device)
	}
	if f.OnlyErrors {
		conds = append(conds, "status >= 400")
	}
	if f.Status != nil {
		conds = append(conds, "status=?")
		args = append(args, *f.Status)
	}
	if f.From != nil {
		conds = append(conds, "created_at >= ?")
		args = append(args, *f.From)
	}
	if f.To != nil {
		conds = append(conds, "created_at <= ?")
		args = append(args, *f.To)
	}
	if len(conds) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}
