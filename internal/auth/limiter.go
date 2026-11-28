package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"sync"
	"time"
)

const (
	// defaultLimiterMaxEntries bounds the in-memory limiter when every request
	// carries a unique key (unique email, download token or client IP).
	defaultLimiterMaxEntries = 10_000
	// limiterCleanupInterval throttles the full expiry sweep so normal traffic
	// does not scan the whole map on every request.
	limiterCleanupInterval = time.Minute
)

// HashKey returns a stable 128-bit hex digest used as the sensitive part of a
// rate-limit key. Emails, one-time tokens and download tokens must never appear
// verbatim in the in-memory limiter maps (or in a heap dump).
func HashKey(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:16])
}

type Limiter struct {
	mu       sync.Mutex
	attempts map[string][]time.Time
	failures map[string]int
	locks    map[string]time.Time
	// expires is the key registry: every touched key carries the time after
	// which its attempts, failures and lock are irrelevant and can be dropped.
	expires     map[string]time.Time
	now         func() time.Time
	maxEntries  int
	lastCleanup time.Time
}

func NewLimiter() *Limiter {
	return newLimiter(defaultLimiterMaxEntries)
}

func newLimiter(maxEntries int) *Limiter {
	return &Limiter{
		attempts:   make(map[string][]time.Time),
		failures:   make(map[string]int),
		locks:      make(map[string]time.Time),
		expires:    make(map[string]time.Time),
		now:        time.Now,
		maxEntries: maxEntries,
	}
}

func (l *Limiter) Allow(key string, limit int, window time.Duration) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	l.cleanupLocked(now)

	if expiry, ok := l.locks[key]; ok {
		if now.Before(expiry) {
			l.touchLocked(key, expiry)
			return false, expiry.Sub(now)
		}
		delete(l.locks, key)
		delete(l.failures, key)
	}

	cutoff := now.Add(-window)
	list := l.attempts[key]
	valid := list[:0]
	for _, t := range list {
		if t.After(cutoff) {
			valid = append(valid, t)
		}
	}

	if len(valid) >= limit {
		retryAfter := window - now.Sub(valid[0])
		if retryAfter < 0 {
			retryAfter = 0
		}
		l.attempts[key] = valid
		l.touchLocked(key, now.Add(window))
		return false, retryAfter
	}

	valid = append(valid, now)
	l.attempts[key] = valid
	l.touchLocked(key, now.Add(window))
	return true, 0
}

func (l *Limiter) Locked(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	l.cleanupLocked(now)

	if expiry, ok := l.locks[key]; ok {
		if now.Before(expiry) {
			return true, expiry.Sub(now)
		}
		delete(l.locks, key)
		delete(l.failures, key)
	}
	return false, 0
}

func (l *Limiter) RecordFailure(key string, lockAfter int, lock time.Duration) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	l.cleanupLocked(now)

	if expiry, ok := l.locks[key]; ok {
		if now.Before(expiry) {
			l.touchLocked(key, expiry)
			return true, expiry.Sub(now)
		}
		delete(l.locks, key)
		delete(l.failures, key)
	}
	l.failures[key]++
	if l.failures[key] >= lockAfter {
		expiry := now.Add(lock)
		l.locks[key] = expiry
		l.touchLocked(key, expiry)
		return true, lock
	}
	// Keep the failure counter for at most one lock duration of inactivity so
	// an attacker cannot grow the map with never-locked failure entries.
	l.touchLocked(key, now.Add(lock))
	return false, 0
}

func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	delete(l.attempts, key)
	delete(l.failures, key)
	delete(l.locks, key)
	delete(l.expires, key)
}

// touchLocked records the time after which key carries no state and enforces
// the entry cap. The caller must hold l.mu.
func (l *Limiter) touchLocked(key string, until time.Time) {
	if prev, ok := l.expires[key]; !ok || until.After(prev) {
		l.expires[key] = until
	}
	l.enforceLimitLocked()
}

// cleanupLocked drops keys whose attempts, failures and locks have all expired.
// It runs at most once per limiterCleanupInterval unless the map is over the
// entry cap, in which case the cap path performs its own expiry pass.
func (l *Limiter) cleanupLocked(now time.Time) {
	if len(l.expires) == 0 {
		l.lastCleanup = now
		return
	}
	if !l.lastCleanup.IsZero() && now.Sub(l.lastCleanup) < limiterCleanupInterval &&
		(l.maxEntries <= 0 || len(l.expires) <= l.maxEntries) {
		return
	}
	l.lastCleanup = now
	for key, expiry := range l.expires {
		if !expiry.After(now) {
			l.dropLocked(key)
		}
	}
	l.enforceLimitLocked()
}

// enforceLimitLocked keeps the map bounded. Expired keys go first; when the map
// is still too large (a flood of unique keys inside one window) the entries
// that expire soonest are evicted down to 90% of the limit, so the sort runs
// once per batch instead of once per request.
func (l *Limiter) enforceLimitLocked() {
	if l.maxEntries <= 0 || len(l.expires) <= l.maxEntries {
		return
	}
	now := l.now()
	for key, expiry := range l.expires {
		if !expiry.After(now) {
			l.dropLocked(key)
		}
	}
	if len(l.expires) <= l.maxEntries {
		return
	}

	target := l.maxEntries - l.maxEntries/10
	if target < 1 {
		target = 1
	}
	keys := make([]string, 0, len(l.expires))
	for key := range l.expires {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		return l.expires[keys[i]].Before(l.expires[keys[j]])
	})
	for _, key := range keys[:len(keys)-target] {
		l.dropLocked(key)
	}
}

func (l *Limiter) dropLocked(key string) {
	delete(l.attempts, key)
	delete(l.failures, key)
	delete(l.locks, key)
	delete(l.expires, key)
}
