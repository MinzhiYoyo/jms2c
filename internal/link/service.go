package link

import (
	"context"
	"errors"
	"fmt"
	"time"

	"jms2c/internal/store"
)

// Service errors are stable values the web layer maps to status codes:
// ErrInvalidName/ErrExpiryInvalid -> 400, ErrForbidden -> 404,
// ErrDuplicateName/ErrLimit/ErrBlocked -> 409.
var (
	ErrLimit           = errors.New("link: limit reached")
	ErrDuplicateName   = errors.New("link: name already taken")
	ErrInvalidName     = errors.New("link: invalid name")
	ErrForbidden       = errors.New("link: not found or not permitted")
	ErrBlocked         = errors.New("link: blocked by administrator")
	ErrDisabled        = errors.New("link: disabled by user")
	ErrExpired         = errors.New("link: expired")
	ErrAccountInactive = errors.New("link: account is not active")
	ErrInvalidToken    = errors.New("link: invalid token")
	ErrStaleToken      = errors.New("link: token version is stale")
	ErrExpiryInvalid   = errors.New("link: expiry must be in the future")
)

// Actor is the authenticated principal performing an operation. Admins may
// manage every user's links; normal users may only manage their own.
type Actor struct {
	UserID  int64
	IsAdmin bool
}

func (a Actor) canManage(userID int64) bool {
	return a.IsAdmin || (a.UserID > 0 && a.UserID == userID)
}

// ServiceConfig mirrors security.links for the operations the service owns.
type ServiceConfig struct {
	MaxPerUser           int
	NameMaxLen           int
	LastUsedTouchSeconds int
	AcceptLegacyTokens   bool
}

// Change is the result of a mutating operation. Previous is the row as it was
// before the change (nil for Create) so the web layer can write the audit
// detail without a second lookup.
type Change struct {
	Link     *store.UserLink
	Previous *store.UserLink
}

// Validation is a successfully resolved download token.
type Validation struct {
	Token  LinkToken
	Link   *store.UserLink
	User   *store.User
	Status string
}

// Service is the single entry point for link creation, management and token
type Service struct {
	mgr   *Manager
	links store.UserLinkRepo
	cfg   ServiceConfig
	now   func() int64
}

// NewService wires the token manager and the user_links repository. Config
// values come from security.links; zero values fall back to the documented
// defaults so a partially filled config cannot create unbounded links.
func NewService(mgr *Manager, links store.UserLinkRepo, cfg ServiceConfig) *Service {
	if cfg.MaxPerUser <= 0 {
		cfg.MaxPerUser = 10
	}
	if cfg.NameMaxLen <= 0 {
		cfg.NameMaxLen = 40
	}
	if cfg.NameMaxLen > store.MaxLinkNameLen {
		cfg.NameMaxLen = store.MaxLinkNameLen
	}
	return &Service{
		mgr:   mgr,
		links: links,
		cfg:   cfg,
		now:   func() int64 { return time.Now().Unix() },
	}
}

// Config returns the effective service configuration.
func (s *Service) Config() ServiceConfig { return s.cfg }

// TokenForLink returns the v0.8 l{linkID}.{version} token for a link.
func (s *Service) TokenForLink(l *store.UserLink) string {
	if s == nil || s.mgr == nil || l == nil {
		return ""
	}
	return s.mgr.TokenForLink(l.ID, l.TokenVersion)
}

// LegacyToken returns the v0.5 u{userID}.{version} token for a user. Only the
// default link accepts it; it exists for compatibility routes and migration
// checks.
func (s *Service) LegacyToken(u *store.User) string {
	if s == nil || s.mgr == nil || u == nil {
		return ""
	}
	return s.mgr.Token(u.ID, u.LinkVersion)
}

// List returns a user's links ordered default first. The actor must own the
// user or be an administrator.
func (s *Service) List(ctx context.Context, actor Actor, userID int64) ([]store.LinkView, error) {
	if !actor.canManage(userID) {
		return nil, ErrForbidden
	}
	if s.links == nil {
		return nil, fmt.Errorf("link: repository not configured")
	}
	links, err := s.links.ListByUser(ctx, userID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	now := s.now()
	views := make([]store.LinkView, 0, len(links))
	for i := range links {
		views = append(views, links[i].View(now))
	}
	return views, nil
}

// Get returns one link owned by userID.
func (s *Service) Get(ctx context.Context, actor Actor, userID, linkID int64) (*store.UserLink, error) {
	if !actor.canManage(userID) {
		return nil, ErrForbidden
	}
	if s.links == nil {
		return nil, fmt.Errorf("link: repository not configured")
	}
	l, err := s.links.GetOwned(ctx, userID, linkID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	return l, nil
}

// Create adds a non-default link for userID.
func (s *Service) Create(ctx context.Context, actor Actor, userID int64, name string) (Change, error) {
	if !actor.canManage(userID) {
		return Change{}, ErrForbidden
	}
	if s.links == nil {
		return Change{}, fmt.Errorf("link: repository not configured")
	}
	clean, err := store.NormalizeLinkName(name, s.cfg.NameMaxLen)
	if err != nil {
		return Change{}, ErrInvalidName
	}
	l, err := s.links.Create(ctx, userID, clean, s.cfg.MaxPerUser)
	if err != nil {
		return Change{}, mapStoreError(err)
	}
	return Change{Link: l}, nil
}

// Rename changes a link's display name.
func (s *Service) Rename(ctx context.Context, actor Actor, userID, linkID int64, name string) (Change, error) {
	if !actor.canManage(userID) {
		return Change{}, ErrForbidden
	}
	if s.links == nil {
		return Change{}, fmt.Errorf("link: repository not configured")
	}
	clean, err := store.NormalizeLinkName(name, s.cfg.NameMaxLen)
	if err != nil {
		return Change{}, ErrInvalidName
	}
	previous, err := s.links.GetOwned(ctx, userID, linkID)
	if err != nil {
		return Change{}, mapStoreError(err)
	}
	updated, err := s.links.Rename(ctx, userID, linkID, clean)
	if err != nil {
		return Change{}, mapStoreError(err)
	}
	return Change{Link: updated, Previous: previous}, nil
}

// Rotate replaces one link's token version. Resetting the default link also
// invalidates the legacy u{userID} token because both formats share the version.
func (s *Service) Rotate(ctx context.Context, actor Actor, userID, linkID int64) (Change, error) {
	if !actor.canManage(userID) {
		return Change{}, ErrForbidden
	}
	if s.links == nil {
		return Change{}, fmt.Errorf("link: repository not configured")
	}
	previous, err := s.links.GetOwned(ctx, userID, linkID)
	if err != nil {
		return Change{}, mapStoreError(err)
	}
	updated, err := s.links.Rotate(ctx, userID, linkID, s.now())
	if err != nil {
		return Change{}, mapStoreError(err)
	}
	return Change{Link: updated, Previous: previous}, nil
}

// SetEnabled toggles a link for its owner or an administrator. A normal user
// cannot re-enable a link the administrator blocked; that is ErrBlocked.
func (s *Service) SetEnabled(ctx context.Context, actor Actor, userID, linkID int64, enabled bool) (Change, error) {
	if !actor.canManage(userID) {
		return Change{}, ErrForbidden
	}
	if s.links == nil {
		return Change{}, fmt.Errorf("link: repository not configured")
	}
	previous, err := s.links.GetOwned(ctx, userID, linkID)
	if err != nil {
		return Change{}, mapStoreError(err)
	}
	if !actor.IsAdmin && enabled && previous.AdminBlocked {
		return Change{}, ErrBlocked
	}
	updated, err := s.links.SetEnabled(ctx, userID, linkID, enabled)
	if err != nil {
		return Change{}, mapStoreError(err)
	}
	return Change{Link: updated, Previous: previous}, nil
}

// SetBlocked is administrator-only. It changes admin_blocked and mirrors the
// default link to users.admin_blocked.
func (s *Service) SetBlocked(ctx context.Context, actor Actor, userID, linkID int64, blocked bool) (Change, error) {
	if !actor.IsAdmin {
		return Change{}, ErrForbidden
	}
	if s.links == nil {
		return Change{}, fmt.Errorf("link: repository not configured")
	}
	previous, err := s.links.GetOwned(ctx, userID, linkID)
	if err != nil {
		return Change{}, mapStoreError(err)
	}
	updated, err := s.links.SetBlocked(ctx, userID, linkID, blocked)
	if err != nil {
		return Change{}, mapStoreError(err)
	}
	return Change{Link: updated, Previous: previous}, nil
}

// SetExpiry is administrator-only. nil clears the expiry; any other value must
// be in the future.
func (s *Service) SetExpiry(ctx context.Context, actor Actor, userID, linkID int64, at *int64) (Change, error) {
	if !actor.IsAdmin {
		return Change{}, ErrForbidden
	}
	if s.links == nil {
		return Change{}, fmt.Errorf("link: repository not configured")
	}
	now := s.now()
	if at != nil && *at <= now {
		return Change{}, ErrExpiryInvalid
	}
	previous, err := s.links.GetOwned(ctx, userID, linkID)
	if err != nil {
		return Change{}, mapStoreError(err)
	}
	updated, err := s.links.SetExpiry(ctx, userID, linkID, at)
	if err != nil {
		return Change{}, mapStoreError(err)
	}
	return Change{Link: updated, Previous: previous}, nil
}

// Stats returns per-link successful download counts and last-success times.
func (s *Service) Stats(ctx context.Context, actor Actor, userID int64) ([]store.LinkStat, error) {
	if !actor.canManage(userID) {
		return nil, ErrForbidden
	}
	if s.links == nil {
		return nil, fmt.Errorf("link: repository not configured")
	}
	stats, err := s.links.StatsByUser(ctx, userID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	return stats, nil
}

// ValidateToken resolves a token to its link and owner and checks version and
// state. Any failure is safe to report as a unified 404; the returned error
// only exists so the caller can audit the specific reason.
func (s *Service) ValidateToken(ctx context.Context, token string, now int64) (*Validation, error) {
	if s == nil || s.mgr == nil || s.links == nil {
		return nil, ErrInvalidToken
	}
	parsed, ok := s.mgr.ParseAny(token)
	if !ok {
		return nil, ErrInvalidToken
	}
	if now <= 0 {
		now = s.now()
	}

	switch parsed.Kind {
	case KindLegacy:
		if !s.cfg.AcceptLegacyTokens {
			return nil, ErrInvalidToken
		}
		defaultLink, err := s.links.GetDefault(ctx, parsed.UserID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, ErrInvalidToken
			}
			return nil, err
		}
		if !defaultLink.IsDefault || defaultLink.UserID != parsed.UserID {
			return nil, ErrInvalidToken
		}
		if parsed.Version != defaultLink.TokenVersion {
			return nil, ErrStaleToken
		}
		joined, err := s.links.GetByIDWithUser(ctx, defaultLink.ID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, ErrInvalidToken
			}
			return nil, err
		}
		return validateJoined(parsed, joined, now)

	case KindLink:
		joined, err := s.links.GetByIDWithUser(ctx, parsed.LinkID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, ErrInvalidToken
			}
			return nil, err
		}
		if parsed.Version != joined.Link.TokenVersion {
			return nil, ErrStaleToken
		}
		return validateJoined(parsed, joined, now)

	default:
		return nil, ErrInvalidToken
	}
}

func validateJoined(token LinkToken, joined *store.UserLinkWithUser, now int64) (*Validation, error) {
	if joined == nil || joined.Link == nil || joined.User == nil {
		return nil, ErrInvalidToken
	}
	status := joined.LinkStatus(now)
	switch status {
	case "ok":
		return &Validation{Token: token, Link: joined.Link, User: joined.User, Status: status}, nil
	case "blocked":
		return nil, ErrBlocked
	case "off":
		return nil, ErrDisabled
	case "expired":
		return nil, ErrExpired
	default:
		return nil, ErrAccountInactive
	}
}

// TouchLastUsed records a successful download, throttled by
// security.links.last_used_touch_seconds. Failures are not fatal to the
// download; callers may log them.
func (s *Service) TouchLastUsed(ctx context.Context, linkID int64, now int64) error {
	if s == nil || s.links == nil || linkID <= 0 {
		return nil
	}
	return s.links.TouchLastUsed(ctx, linkID, now, int64(s.cfg.LastUsedTouchSeconds))
}

func mapStoreError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrLinkLimitReached):
		return ErrLimit
	case errors.Is(err, store.ErrLinkNameTaken):
		return ErrDuplicateName
	case errors.Is(err, store.ErrLinkNameInvalid):
		return ErrInvalidName
	case errors.Is(err, store.ErrLinkExpiryInvalid):
		return ErrExpiryInvalid
	case errors.Is(err, store.ErrNotFound):
		return ErrForbidden
	default:
		return err
	}
}
