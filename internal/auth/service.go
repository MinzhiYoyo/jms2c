package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"jms2c/internal/config"
	"jms2c/internal/store"
)

type Service struct {
	st        *store.Store
	cfg       *config.Config
	hasher    *PasswordHasher
	dummyHash string
}

func NewService(st *store.Store, cfg *config.Config) *Service {
	hasher := NewPasswordHasher(cfg.Security.Argon2)
	dummy, _ := hasher.Hash("dummy")
	return &Service{
		st:        st,
		cfg:       cfg,
		hasher:    hasher,
		dummyHash: dummy,
	}
}

func (s *Service) Authenticate(u *store.User, password string) bool {
	if u == nil || !u.IsActive() || u.PasswordHash == "" {
		_ = s.hasher.Verify(password, s.dummyHash)
		return false
	}
	return s.hasher.Verify(password, u.PasswordHash)
}

func (s *Service) CreateOneTimeToken(ctx context.Context, tx *store.Tx, userID int64, purpose string) (string, error) {
	raw, err := NewToken()
	if err != nil {
		return "", err
	}
	hash := HashToken(raw)
	now := time.Now().Unix()
	var expiresAt int64
	switch purpose {
	case TokenPurposeInvite:
		expiresAt = now + int64(s.cfg.Security.InviteTTLHours)*3600
	case TokenPurposeReset:
		expiresAt = now + int64(s.cfg.Security.ResetTTLMinutes)*60
	default:
		return "", fmt.Errorf("invalid token purpose: %s", purpose)
	}
	t := &store.OneTimeToken{
		UserID:    userID,
		Purpose:   purpose,
		TokenHash: hash,
		ExpiresAt: expiresAt,
		CreatedAt: now,
	}
	if err := tx.Tokens().Create(ctx, t); err != nil {
		return "", err
	}
	return raw, nil
}

func (s *Service) ConsumeOneTimeToken(ctx context.Context, tx *store.Tx, raw, purpose string) (int64, error) {
	hash := HashToken(raw)
	t, err := tx.Tokens().GetByHash(ctx, hash)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return 0, errors.New("invalid or expired token")
		}
		return 0, err
	}
	if t.ConsumedAt != nil {
		return 0, errors.New("invalid or expired token")
	}
	now := time.Now().Unix()
	if t.ExpiresAt <= now {
		return 0, errors.New("invalid or expired token")
	}
	if t.Purpose != purpose {
		return 0, errors.New("invalid or expired token")
	}
	userID, gotPurpose, err := tx.Tokens().Consume(ctx, hash)
	if err != nil {
		return 0, errors.New("invalid or expired token")
	}
	if gotPurpose != purpose {
		return 0, errors.New("invalid or expired token")
	}
	return userID, nil
}
