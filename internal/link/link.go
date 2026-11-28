package link

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"jms2c/internal/store"
)

// TokenKind identifies the two token formats accepted by the download entry.
type TokenKind string

const (
	// KindLegacy is the v0.5 format u{userID}.{version}.{hmac}. It only
	// resolves to a user's default link.
	KindLegacy TokenKind = "legacy"
	// KindLink is the v0.8 format l{linkID}.{version}.{hmac}.
	KindLink TokenKind = "link"
)

// LinkToken is the verified payload of one token. UserID is set for legacy
// tokens, LinkID for link tokens; Version is always present.
type LinkToken struct {
	Kind    TokenKind
	UserID  int64
	LinkID  int64
	Version int
}

// Manager derives and verifies HMAC-SHA256 direct-link tokens.
type Manager struct {
	key []byte
}

// New creates a Manager with the given secret key.
// An empty or nil key is accepted; all verification will fail.
func New(key []byte) *Manager {
	return &Manager{key: key}
}

// Token returns a token of the form u{userID}.{version}.{base64url(HMAC-SHA256)}.
// Returns an empty string if userID or version are not positive, or if the key is empty.
func (m *Manager) Token(userID int64, version int) string {
	return m.sign('u', userID, version)
}

// TokenForLink returns a token of the form
// l{linkID}.{version}.{base64url(HMAC-SHA256)}.
// Returns an empty string if linkID or version are not positive, or if the key
// is empty.
func (m *Manager) TokenForLink(linkID int64, version int) string {
	return m.sign('l', linkID, version)
}

func (m *Manager) sign(prefix byte, id int64, version int) string {
	if len(m.key) == 0 || id <= 0 || version <= 0 {
		return ""
	}
	payload := fmt.Sprintf("%c%d.%d", prefix, id, version)
	return payload + "." + m.signature(payload)
}

func (m *Manager) signature(payload string) string {
	mac := hmac.New(sha256.New, m.key)
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// Parse verifies a legacy token's format and signature using constant-time
// comparison. On success it returns the embedded userID and version.
// New-format tokens always fail here; use ParseAny for both formats.
func (m *Manager) Parse(token string) (userID int64, version int, ok bool) {
	parsed, ok := m.parse(token, 'u')
	if !ok {
		return 0, 0, false
	}
	return parsed.UserID, parsed.Version, true
}

// ParseAny verifies either token format and returns its kind and identifiers.
// It rejects mixed prefixes, non-positive IDs or versions, malformed segments
// and invalid signatures. Database existence is checked by the caller.
func (m *Manager) ParseAny(token string) (LinkToken, bool) {
	if len(m.key) == 0 {
		return LinkToken{}, false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return LinkToken{}, false
	}
	if len(parts[0]) < 2 {
		return LinkToken{}, false
	}

	switch parts[0][0] {
	case 'u':
		return m.parse(token, 'u')
	case 'l':
		return m.parse(token, 'l')
	default:
		return LinkToken{}, false
	}
}

func (m *Manager) parse(token string, prefix byte) (LinkToken, bool) {
	if len(m.key) == 0 {
		return LinkToken{}, false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return LinkToken{}, false
	}
	if len(parts[0]) < 2 || parts[0][0] != prefix {
		return LinkToken{}, false
	}

	id, err := strconv.ParseInt(parts[0][1:], 10, 64)
	if err != nil || id <= 0 {
		return LinkToken{}, false
	}
	version, err := strconv.Atoi(parts[1])
	if err != nil || version <= 0 {
		return LinkToken{}, false
	}

	// Rebuild the canonical payload instead of reusing the raw segments so
	// alternative number spellings ("+1", "01", "1_0") can never validate.
	payload := fmt.Sprintf("%c%d.%d", prefix, id, version)
	if !hmac.Equal([]byte(parts[2]), []byte(m.signature(payload))) {
		return LinkToken{}, false
	}

	if prefix == 'u' {
		return LinkToken{Kind: KindLegacy, UserID: id, Version: version}, true
	}
	return LinkToken{Kind: KindLink, LinkID: id, Version: version}, true
}

// Validate checks that a legacy token matches the user (ID, version) and that
// the user's link is currently valid. It keeps the v0.5 behaviour for callers
// that still hold a *store.User; new code should resolve tokens through
// Service.ValidateToken so it can read user_links.
func (m *Manager) Validate(token string, user *store.User, now int64) bool {
	return m.ValidateLegacy(token, user, now)
}

// ValidateLegacy is the explicit name for the v0.5 compatibility check.
func (m *Manager) ValidateLegacy(token string, user *store.User, now int64) bool {
	if user == nil {
		return false
	}
	uid, ver, ok := m.Parse(token)
	if !ok {
		return false
	}
	if uid != user.ID || ver != user.LinkVersion {
		return false
	}
	return user.LinkValid(now)
}
