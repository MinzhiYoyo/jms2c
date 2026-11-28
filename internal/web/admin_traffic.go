package web

import (
	"context"
	"log/slog"
	"strconv"
	"time"

	"jms2c/internal/parser"
	"jms2c/internal/store"
)

// adminJobTrafficView is one job's current subscription traffic summary. It is
// read from the current artifact version's subscription-userinfo snapshot, not
// by calling the upstream on every page render.
type adminJobTrafficView struct {
	JobName        string
	ArtifactSlug   string
	HasData        bool
	ExpiresAt      int64
	UsedBytes      int64
	TotalBytes     int64
	RemainingBytes int64
}

// adminJobTraffic builds one row per configured job, in config order. Missing
// artifacts or versions render as "no data" instead of hiding the job.
func (s *Server) adminJobTraffic(ctx context.Context) []adminJobTrafficView {
	jobs := s.deps.Jobs.JobNames()
	if len(jobs) == 0 {
		return nil
	}
	arts, err := s.deps.Store.Artifacts().List(ctx)
	if err != nil {
		s.deps.Log.Error("list artifacts for admin traffic", slog.Any("error", err))
	}
	bySlug := make(map[string]store.Artifact, len(arts))
	for _, art := range arts {
		bySlug[art.Slug] = art
	}

	views := make([]adminJobTrafficView, 0, len(jobs))
	for _, jobName := range jobs {
		view := adminJobTrafficView{JobName: jobName}
		def, ok := s.deps.Jobs.Def(jobName)
		if !ok {
			views = append(views, view)
			continue
		}
		view.ArtifactSlug = def.Slug
		art, ok := bySlug[def.Slug]
		if !ok {
			views = append(views, view)
			continue
		}
		version, err := s.deps.Store.Artifacts().CurrentVersion(ctx, art.ID)
		if err != nil || version == nil {
			views = append(views, view)
			continue
		}
		info, ok := parser.ParseSubscriptionUserinfo(version.SubscriptionUserinfo())
		if !ok {
			views = append(views, view)
			continue
		}
		view.HasData = true
		view.ExpiresAt = info.ExpireAt
		view.UsedBytes = info.UploadB + info.DownloadB
		view.TotalBytes = info.TotalB
		view.RemainingBytes = info.TotalB - view.UsedBytes
		if view.RemainingBytes < 0 {
			view.RemainingBytes = 0
		}
		views = append(views, view)
	}
	return views
}

// trafficNextReset returns the next monthly reset at 00:00 in loc. New
// snapshots carry bw_reset_day_of_month; older snapshots only carry the UTC
// date encoded in expire, which is the reset day the parser used.
func trafficNextReset(expireAt int64, resetDay int, now time.Time, loc *time.Location) int64 {
	if resetDay <= 0 && expireAt > 0 {
		resetDay = time.Unix(expireAt, 0).UTC().Day()
	}
	return parser.NextTrafficReset(resetDay, now, loc)
}

// trafficByteSize renders subscription traffic in 1024-based MB/GB/TB with one
// overview use this formatter.
func trafficByteSize(n int64) string {
	if n <= 0 {
		return "0.0 MB"
	}
	value := float64(n)
	const (
		mb = 1024 * 1024
		gb = 1024 * mb
		tb = 1024 * gb
	)
	switch {
	case value < gb:
		return strconv.FormatFloat(value/mb, 'f', 1, 64) + " MB"
	case value < tb:
		return strconv.FormatFloat(value/gb, 'f', 1, 64) + " GB"
	default:
		return strconv.FormatFloat(value/tb, 'f', 1, 64) + " TB"
	}
}
