package auth

import (
	"context"
	"errors"
	"net/http"
	"time"

	"jms2c/internal/config"
	"jms2c/internal/store"
)

type SessionManager struct {
	st  *store.Store
	cfg *config.Config
}

func NewSessionManager(st *store.Store, cfg *config.Config) *SessionManager {
	return &SessionManager{st: st, cfg: cfg}
}

func (m *SessionManager) CookieName() string {
	if m.cfg.Server.DevInsecureCookies {
		return "jms_session"
	}
	return "__Host-jms_session"
}

func (m *SessionManager) Create(ctx context.Context, userID int64, remember bool, ipHash, userAgent string) (raw string, sess *store.Session, err error) {
	raw, err = NewSessionID()
	if err != nil {
		return "", nil, err
	}
	idHash := HashSessionID(raw)
	csrf, err := NewCSRFToken()
	if err != nil {
		return "", nil, err
	}
	now := time.Now().Unix()
	// R3：不再区分 remember 的 365 天绝对过期；会话只受空闲超时约束。
	// remember 参数保留用于兼容旧调用方，但不再影响过期时间或 Cookie。
	idleSec := int64(m.cfg.Security.SessionIdleMinutes) * 60
	if idleSec <= 0 {
		idleSec = 720 * 60
	}
	expiresAt := now + idleSec
	sess = &store.Session{
		IDHash:     idHash,
		UserID:     userID,
		CSRFToken:  csrf,
		ExpiresAt:  expiresAt,
		LastSeenAt: now,
		CreatedAt:  now,
		IPHash:     ipHash,
		UserAgent:  userAgent,
	}
	if err := m.st.Sessions().Create(ctx, sess); err != nil {
		return "", nil, err
	}
	return raw, sess, nil
}

func (m *SessionManager) Load(ctx context.Context, raw string) (*store.Session, *store.User, error) {
	if raw == "" {
		return nil, nil, ErrNoSession
	}
	idHash := HashSessionID(raw)
	sess, err := m.st.Sessions().Get(ctx, idHash)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, ErrNoSession
		}
		return nil, nil, err
	}
	now := time.Now().Unix()
	idleSec := int64(m.cfg.Security.SessionIdleMinutes) * 60
	if idleSec <= 0 {
		idleSec = 720 * 60
	}
	// R3：有效性只由 last_seen_at + 空闲超时决定；expires_at 保留为兼容字段，
	// 不再作为提前失效的依据。
	if sess.LastSeenAt+idleSec <= now {
		_ = m.st.Sessions().Delete(ctx, idHash)
		return nil, nil, ErrNoSession
	}
	user, err := m.st.Users().GetByID(ctx, sess.UserID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			_ = m.st.Sessions().Delete(ctx, idHash)
			return nil, nil, ErrNoSession
		}
		return nil, nil, err
	}
	if !user.IsActive() {
		_ = m.st.Sessions().Delete(ctx, idHash)
		return nil, nil, ErrNoSession
	}
	touchSec := int64(m.cfg.Security.SessionTouchSeconds)
	if now-sess.LastSeenAt >= touchSec {
		if err := m.st.Sessions().Touch(ctx, idHash, now); err != nil {
			return nil, nil, err
		}
		sess.LastSeenAt = now
	}
	return sess, user, nil
}

func (m *SessionManager) Destroy(ctx context.Context, raw string) error {
	if raw == "" {
		return nil
	}
	idHash := HashSessionID(raw)
	return m.st.Sessions().Delete(ctx, idHash)
}

func (m *SessionManager) WriteCookie(w http.ResponseWriter, raw string, remember bool, expiresAt int64) {
	// R3：会话 Cookie 始终是浏览器会话 Cookie，不再因 remember 写入持久 Expires。
	// remember/expiresAt 参数保留用于兼容旧调用方。
	_ = remember
	_ = expiresAt
	cookie := &http.Cookie{
		Name:     m.CookieName(),
		Value:    raw,
		Path:     "/",
		HttpOnly: true,
		Secure:   m.cfg.Server.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	}
	http.SetCookie(w, cookie)
}

func (m *SessionManager) ClearCookie(w http.ResponseWriter) {
	cookie := &http.Cookie{
		Name:     m.CookieName(),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
		HttpOnly: true,
		Secure:   m.cfg.Server.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	}
	http.SetCookie(w, cookie)
}

var ErrNoSession = errors.New("no valid session")
