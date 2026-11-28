package account

import (
	"context"
	"crypto/rand"
	"errors"
	"math/big"
	"strconv"
	"strings"

	"jms2c/internal/audit"
	"jms2c/internal/auth"
	"jms2c/internal/store"
)

const (
	// maxRegularUsers 是普通用户上限，管理员不计入。
	maxRegularUsers = 10
	// generatedPasswordLength 确保随机密码长度不低于规格要求的 24 字符。
	generatedPasswordLength = 24
)

const (
	passwordLower   = "abcdefghijklmnopqrstuvwxyz"
	passwordUpper   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	passwordDigits  = "0123456789"
	passwordSymbols = passwordLower + passwordUpper + passwordDigits
)

// GeneratePassword 生成 24 位随机密码，保证同时包含大写、小写和数字。
// 使用 crypto/rand，不使用 math/rand。
func GeneratePassword() (string, error) {
	out := make([]byte, 0, generatedPasswordLength)
	for _, set := range []string{passwordLower, passwordUpper, passwordDigits} {
		ch, err := randomChar(set)
		if err != nil {
			return "", err
		}
		out = append(out, ch)
	}
	for len(out) < generatedPasswordLength {
		ch, err := randomChar(passwordSymbols)
		if err != nil {
			return "", err
		}
		out = append(out, ch)
	}
	// Fisher-Yates 打乱，避免前三位固定为小写/大写/数字。
	for i := len(out) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", err
		}
		out[i], out[j.Int64()] = out[j.Int64()], out[i]
	}
	return string(out), nil
}

func randomChar(set string) (byte, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
	if err != nil {
		return 0, err
	}
	return set[n.Int64()], nil
}

// EnsureAdmin 初始化或同步唯一管理员。
// 首次创建返回随机明文密码和 created=true；已有管理员时返回空明文，
func (s *Service) EnsureAdmin(ctx context.Context, email string) (string, bool, error) {
	email = normalizeEmail(email)
	if !validEmail(email) {
		return "", false, ErrInvalidEmail
	}
	plain, err := GeneratePassword()
	if err != nil {
		return "", false, err
	}
	hash, err := s.hasher.Hash(plain)
	if err != nil {
		return "", false, err
	}

	var created, emailChanged bool
	err = s.st.InTxImmediate(ctx, func(tx *store.Tx) error {
		before, beforeErr := tx.Users().GetAdmin(ctx)
		if beforeErr != nil && !errors.Is(beforeErr, store.ErrNotFound) {
			return beforeErr
		}
		var ensureErr error
		created, ensureErr = tx.Users().EnsureAdmin(ctx, email, hash)
		if ensureErr != nil {
			return ensureErr
		}
		after, afterErr := tx.Users().GetAdmin(ctx)
		if afterErr != nil {
			return afterErr
		}
		if !created && before != nil && before.Email != after.Email {
			emailChanged = true
			if err := tx.Sessions().DeleteByUser(ctx, after.ID, nil); err != nil {
				return err
			}
		}
		return s.writeAuditTx(ctx, tx, "cli", audit.EventCLICommand, 0, "system", "system", "", audit.ResultSuccess, "", map[string]any{
			"action":        "admin.init",
			"created":       created,
			"email_changed": emailChanged,
		})
	})
	if err != nil {
		return "", false, err
	}
	if !created {
		return "", false, nil
	}
	return plain, true, nil
}

// CreateUser 创建普通用户。普通用户上限 10（不含管理员），邮箱冲突返回
// ErrEmailConflict，供 Web 层映射 409。
func (s *Service) CreateUser(ctx context.Context, actorID int64, email, name, password string) (store.User, error) {
	email = normalizeEmail(email)
	name = strings.TrimSpace(name)
	if !validEmail(email) {
		return store.User{}, ErrInvalidEmail
	}
	if name == "" || len([]rune(name)) > 80 {
		return store.User{}, errors.New("姓名必须为 1-80 字符")
	}
	if err := auth.ValidatePassword(password); err != nil {
		return store.User{}, err
	}
	hash, err := s.hasher.Hash(password)
	if err != nil {
		return store.User{}, err
	}

	var created store.User
	var businessErr error
	err = s.st.InTxImmediate(ctx, func(tx *store.Tx) error {
		if existing, err := tx.Users().GetByEmail(ctx, email); err == nil && existing != nil {
			businessErr = ErrEmailConflict
			return s.writeAuditTx(ctx, tx, "web", audit.EventAdminUserCreate, actorID, "admin", "user", "", audit.ResultDenied, "email_conflict", nil)
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		count, err := tx.Users().CountRegularUsers(ctx)
		if err != nil {
			return err
		}
		if count >= maxRegularUsers {
			businessErr = ErrUserLimit
			return s.writeAuditTx(ctx, tx, "web", audit.EventAdminUserCreate, actorID, "admin", "user", "", audit.ResultDenied, "user_limit", map[string]any{
				"count": count,
			})
		}
		u, err := tx.Users().CreateRegularUser(ctx, email, name, hash)
		if err != nil {
			if errors.Is(err, store.ErrEmailConflict) {
				return ErrEmailConflict
			}
			return err
		}
		created = u
		return s.writeAuditTx(ctx, tx, "web", audit.EventAdminUserCreate, actorID, "admin", "user", strconv.FormatInt(u.ID, 10), audit.ResultSuccess, "", map[string]any{
			"name": u.Name,
		})
	})
	if err != nil {
		return store.User{}, err
	}
	if businessErr != nil {
		return store.User{}, businessErr
	}
	return created, nil
}

// ResetPassword 为普通用户生成随机密码，更新哈希并吊销其全部会话。
// 明文密码只作为本次返回值出现，不写日志或审计。
func (s *Service) ResetPassword(ctx context.Context, actorID, targetID int64) (string, error) {
	plain, err := GeneratePassword()
	if err != nil {
		return "", err
	}
	hash, err := s.hasher.Hash(plain)
	if err != nil {
		return "", err
	}

	var businessErr error
	err = s.st.InTxImmediate(ctx, func(tx *store.Tx) error {
		target, err := tx.Users().GetByIDAny(ctx, targetID)
		if err != nil {
			businessErr = err
			return nil
		}
		if target.Role != "user" || target.DeletedAt != nil {
			businessErr = ErrNotRegularUser
			return s.writeAuditTx(ctx, tx, "web", audit.EventAccountPasswordReset, actorID, "admin", "user", strconv.FormatInt(targetID, 10), audit.ResultDenied, "not_regular_user", nil)
		}
		if err := tx.Users().SetPasswordHash(ctx, targetID, hash); err != nil {
			return err
		}
		if err := tx.Sessions().DeleteByUser(ctx, targetID, nil); err != nil {
			return err
		}
		return s.writeAuditTx(ctx, tx, "web", audit.EventAccountPasswordReset, actorID, "admin", "user", strconv.FormatInt(targetID, 10), audit.ResultSuccess, "", map[string]any{
			"sessions_revoked": true,
		})
	})
	if err != nil {
		return "", err
	}
	if businessErr != nil {
		return "", businessErr
	}
	return plain, nil
}

// DisableUser 是 R3 严格版封禁：目标必须是普通用户。
func (s *Service) DisableUser(ctx context.Context, actorID, targetID int64) (*store.User, error) {
	return s.setUserStatus(ctx, actorID, targetID, "disabled", audit.EventAdminUserDisable)
}

// EnableUser 是 R3 严格版解封：目标必须是普通用户，且不恢复会话。
func (s *Service) EnableUser(ctx context.Context, actorID, targetID int64) (*store.User, error) {
	return s.setUserStatus(ctx, actorID, targetID, "active", audit.EventAdminUserEnable)
}

func (s *Service) setUserStatus(ctx context.Context, actorID, targetID int64, status, event string) (*store.User, error) {
	var updated *store.User
	err := s.st.InTxImmediate(ctx, func(tx *store.Tx) error {
		target, err := tx.Users().GetByIDAny(ctx, targetID)
		if err != nil {
			return err
		}
		if target.Role != "user" || target.DeletedAt != nil {
			return ErrNotRegularUser
		}
		if status == "disabled" {
			if target.Status != "active" {
				return ErrInvalidState
			}
			now := s.now()
			if err := tx.Users().SetStatus(ctx, targetID, "disabled", &now); err != nil {
				return err
			}
			if err := s.revokeCredentials(ctx, tx, target); err != nil {
				return err
			}
		} else {
			if target.Status != "disabled" {
				return ErrInvalidState
			}
			if err := tx.Users().SetStatus(ctx, targetID, "active", nil); err != nil {
				return err
			}
		}
		if err := s.writeAuditTx(ctx, tx, "web", event, actorID, "admin", "user", strconv.FormatInt(targetID, 10), audit.ResultSuccess, "", nil); err != nil {
			return err
		}
		row, err := tx.Users().GetByIDAny(ctx, targetID)
		if err != nil {
			return err
		}
		updated = row
		return nil
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// writeAuditTx 在业务事务内写一条 R3 审计；未注入审计器时静默跳过（旧测试）。
func (s *Service) writeAuditTx(ctx context.Context, tx *store.Tx, source, action string, actorID int64, actorRole, targetType, targetID, result, reason string, business map[string]any) error {
	if s.audit == nil {
		return nil
	}
	e := audit.NewEntry(nil, "", "", "")
	e.SetSource(source).SetType(action).SetTarget(targetType, targetID, "").SetResult(result).SetReason(reason)
	if actorID > 0 {
		e.SetActor(&actorID, actorRole, "", "")
	} else {
		e.SetActor(nil, actorRole, "", "")
	}
	for k, v := range business {
		e.SetBusiness(k, v)
	}
	e.Finalize(0, 0, 0)
	return s.audit.WriteEntryTx(ctx, tx, e)
}
