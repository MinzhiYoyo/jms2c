package parser

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type TrafficInfo struct {
	MonthlyLimitB int64 `json:"monthly_bw_limit_b"`
	CounterB      int64 `json:"bw_counter_b"`
	ResetDay      int   `json:"bw_reset_day_of_month"`
}

// TrafficSnapshot is the parsed upstream traffic response. Userinfo is the
// Clash subscription-userinfo header; ResetDay is kept for the admin/account
// pages so the next reset can be recomputed in server.timezone.
type TrafficSnapshot struct {
	Userinfo string
	ResetDay int
}

// SubscriptionUserinfo is the parsed form of the Clash
// `subscription-userinfo` header emitted by FetchTrafficWith.
type SubscriptionUserinfo struct {
	UploadB   int64
	DownloadB int64
	TotalB    int64
	ExpireAt  int64
}

// ParseSubscriptionUserinfo parses values such as
// "upload=0; download=123; total=456; expire=789". Unknown keys are ignored.
func ParseSubscriptionUserinfo(raw string) (SubscriptionUserinfo, bool) {
	var out SubscriptionUserinfo
	seen := false
	for _, part := range strings.Split(raw, ";") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		if err != nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "upload":
			out.UploadB = n
		case "download":
			out.DownloadB = n
		case "total":
			out.TotalB = n
		case "expire":
			out.ExpireAt = n
		default:
			continue
		}
		seen = true
	}
	return out, seen
}

func FetchTraffic(url string) (string, error) {
	return FetchTrafficWith(context.Background(), http.DefaultClient, url, 0)
}

func FetchTrafficWith(ctx context.Context, client *http.Client, url string, maxBytes int64) (string, error) {
	snapshot, err := FetchTrafficSnapshotWith(ctx, client, url, maxBytes)
	if err != nil {
		return "", err
	}
	return snapshot.Userinfo, nil
}

// FetchTrafficSnapshotWith returns both the subscription-userinfo header and
// the upstream reset day. Callers that persist a snapshot store the reset day
// separately so the page can recompute midnight in server.timezone later.
func FetchTrafficSnapshotWith(ctx context.Context, client *http.Client, url string, maxBytes int64) (TrafficSnapshot, error) {
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return TrafficSnapshot{}, fmt.Errorf("failed to build traffic request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return TrafficSnapshot{}, fmt.Errorf("failed to fetch traffic info: %w", err)
	}
	defer resp.Body.Close()

	var body []byte
	if maxBytes > 0 {
		lr := io.LimitReader(resp.Body, maxBytes+1)
		body, err = io.ReadAll(lr)
		if err == nil && int64(len(body)) > maxBytes {
			return TrafficSnapshot{}, fmt.Errorf("response exceeds %d bytes", maxBytes)
		}
	} else {
		body, err = io.ReadAll(resp.Body)
	}
	if err != nil {
		return TrafficSnapshot{}, fmt.Errorf("failed to read traffic response: %w", err)
	}

	var info TrafficInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return TrafficSnapshot{}, fmt.Errorf("failed to parse traffic JSON: %w", err)
	}
	resetDay := info.ResetDay
	if resetDay < 1 || resetDay > 31 {
		resetDay = 0
	}

	expire := calculateExpireTimestamp(resetDay)
	header := fmt.Sprintf("upload=0; download=%d; total=%d; expire=%d", info.CounterB, info.MonthlyLimitB, expire)
	return TrafficSnapshot{Userinfo: header, ResetDay: resetDay}, nil
}

func calculateExpireTimestamp(resetDay int) int64 {
	return NextTrafficReset(resetDay, time.Now(), time.UTC)
}

// NextTrafficReset returns the next monthly reset at 00:00 in loc. When today
// is before this month's reset day the current month is used; otherwise the
// next month is used. A day past the end of the month is clamped to its last
func NextTrafficReset(resetDay int, now time.Time, loc *time.Location) int64 {
	if resetDay <= 0 || resetDay > 31 {
		return 0
	}
	if loc == nil {
		loc = time.Local
	}
	localNow := now.In(loc)
	year, month := localNow.Year(), localNow.Month()
	candidate := trafficResetDate(year, month, resetDay, loc)
	if !localNow.Before(candidate) {
		next := time.Date(year, month+1, 1, 0, 0, 0, 0, loc)
		candidate = trafficResetDate(next.Year(), next.Month(), resetDay, loc)
	}
	return candidate.Unix()
}

func trafficResetDate(year int, month time.Month, day int, loc *time.Location) time.Time {
	lastDay := time.Date(year, month+1, 0, 0, 0, 0, 0, loc).Day()
	if day > lastDay {
		day = lastDay
	}
	return time.Date(year, month, day, 0, 0, 0, 0, loc)
}
