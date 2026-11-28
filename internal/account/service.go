// Package account implements administrator-driven account lifecycle changes:
// disable/enable, soft delete/restore and direct-link block/unblock.
//
// Every mutation runs inside a BEGIN IMMEDIATE transaction, so last-active-
// administrator checks cannot race with another lifecycle change. Session and
// one-time-token revocation is injected; the default implementation uses the
// transaction repos, which keeps the whole operation atomic.
package account

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"jms2c/internal/audit"
	"jms2c/internal/auth"
	"jms2c/internal/config"
	"jms2c/internal/store"
)

// Errors returned by the lifecycle service. The web layer maps them to 404,
// 409 or 422 responses.
var (
	// ErrNotFound is the store's not-found sentinel.
	ErrNotFound = store.ErrNotFound
	// ErrInvalidState means the target exists but the requested transition is
	// not allowed from its current status.
	ErrInvalidState = errors.New("当前账号状态不允许该操作")
	// ErrAlreadyDeleted means a delete was repeated; callers may treat it as a
	// successful 303 to the detail page without writing another audit row.
	ErrAlreadyDeleted = errors.New("账号已删除")
	// ErrLastAdmin means the operation would remove the last usable active
	// administrator.
	ErrLastAdmin = errors.New("不能操作最后一个可用管理员")
	// ErrEmailConflict means the restore email is already owned by another
	// non-deleted account.
	ErrEmailConflict = errors.New("邮箱已被其他账号使用")
	// ErrInvalidEmail means the supplied restore email is not a plain address.
	ErrInvalidEmail = errors.New("邮箱格式无效")
	// ErrInvalidRole means SetRole received a role other than admin or user.
	ErrInvalidRole = errors.New("角色无效")
	// ErrUserLimit 表示普通用户数量已达 10 的上限（管理员不计入）。
	ErrUserLimit = errors.New("普通用户数量已达上限（10）")
	// ErrNotRegularUser 表示操作目标不是普通用户（例如管理员行）。
	ErrNotRegularUser = errors.New("目标不是普通用户")
)

// AuditWriter 是 R3 业务事务内写审计的最小接口。nil 表示不写审计，
// 便于旧单元测试继续使用 account.New(st)。
type AuditWriter interface {
	WriteEntry(ctx context.Context, e *audit.Entry) error
	WriteEntryTx(ctx context.Context, tx *store.Tx, e *audit.Entry) error
}

// RevokeFunc revokes one category of credentials for user inside tx. The
// default implementations delete all sessions and invalidate unused invite and
// reset tokens.
type RevokeFunc func(ctx context.Context, tx *store.Tx, user *store.User) error

// Options overrides the default credential revocation. Nil fields keep the
// defaults.
type Options struct {
	RevokeSessions RevokeFunc
	RevokeTokens   RevokeFunc
	// Now is the clock used for disabled_at. It defaults to time.Now().Unix.
	Now func() int64
	// Argon2 覆盖密码哈希参数；零值使用配置默认值（生产由 main 注入）。
	Argon2 config.Argon2Config
	// Audit 为 R3 账号操作提供同事务审计写入；nil 表示不写。
	Audit AuditWriter
}

// Service applies account lifecycle changes.
type Service struct {
	st             *store.Store
	revokeSessions RevokeFunc
	revokeTokens   RevokeFunc
	now            func() int64
	hasher         *auth.PasswordHasher
	audit          AuditWriter
}

// New returns a Service using the default revocation functions.
func New(st *store.Store) *Service { return NewWithOptions(st, Options{}) }

// NewWithOptions returns a Service with optional revocation overrides.
func NewWithOptions(st *store.Store, opts Options) *Service {
	s := &Service{
		st:             st,
		revokeSessions: opts.RevokeSessions,
		revokeTokens:   opts.RevokeTokens,
		now:            opts.Now,
	}
	if s.revokeSessions == nil {
		s.revokeSessions = deleteSessions
	}
	if s.revokeTokens == nil {
		s.revokeTokens = invalidateTokens
	}
	if s.now == nil {
		s.now = func() int64 { return time.Now().Unix() }
	}
	argon2 := opts.Argon2
	if argon2.MemoryKiB == 0 && argon2.Iterations == 0 && argon2.Parallelism == 0 {
		argon2 = config.Default().Security.Argon2
	}
	s.hasher = auth.NewPasswordHasher(argon2)
	s.audit = opts.Audit
	return s
}

// SetAuditRecorder 注入 R3 审计写入器；传 nil 可关闭审计（旧测试路径）。
func (s *Service) SetAuditRecorder(rec AuditWriter) { s.audit = rec }

// Disable moves an active account to disabled. The target's sessions and
// unused invite/reset tokens are revoked. The last active administrator cannot
// be disabled.
func (s *Service) Disable(ctx context.Context, actorID, targetID int64) (*store.User, error) {
	return s.mutate(ctx, targetID, func(tx *store.Tx, target *store.User) error {
		if target.DeletedAt != nil || target.Status != "active" {
			return ErrInvalidState
		}
		if err := guardLastAdmin(ctx, tx, target); err != nil {
			return err
		}
		now := s.now()
		if err := tx.Users().SetStatus(ctx, target.ID, "disabled", &now); err != nil {
			return err
		}
		if err := s.revokeCredentials(ctx, tx, target); err != nil {
			return err
		}
		if target.Role == "user" {
			return s.writeAuditTx(ctx, tx, "web", audit.EventAdminUserDisable, actorID, "admin", "user", fmt.Sprintf("%d", target.ID), audit.ResultSuccess, "", map[string]any{
				"sessions_revoked": true,
			})
		}
		return nil
	})
}

// Enable moves a disabled account back to active. It does not create a session;
// existing sessions and unused tokens are revoked.
func (s *Service) Enable(ctx context.Context, actorID, targetID int64) (*store.User, error) {
	return s.mutate(ctx, targetID, func(tx *store.Tx, target *store.User) error {
		if target.DeletedAt != nil || target.Status != "disabled" {
			return ErrInvalidState
		}
		if err := tx.Users().SetStatus(ctx, target.ID, "active", nil); err != nil {
			return err
		}
		if err := s.revokeCredentials(ctx, tx, target); err != nil {
			return err
		}
		if target.Role == "user" {
			return s.writeAuditTx(ctx, tx, "web", audit.EventAdminUserEnable, actorID, "admin", "user", fmt.Sprintf("%d", target.ID), audit.ResultSuccess, "", nil)
		}
		return nil
	})
}

// Delete soft-deletes an account. It records the previous status, revokes
// sessions and tokens, and removes the account's unsent invite/reset mail.
// Audit, run and artifact rows are not touched.
func (s *Service) Delete(ctx context.Context, actorID, targetID int64) (*store.User, error) {
	return s.mutate(ctx, targetID, func(tx *store.Tx, target *store.User) error {
		if target.DeletedAt != nil {
			return ErrAlreadyDeleted
		}
		switch target.Status {
		case "invited", "active", "disabled":
		default:
			return ErrInvalidState
		}
		if err := guardLastAdmin(ctx, tx, target); err != nil {
			return err
		}
		if err := tx.Users().DeleteSoft(ctx, target.ID, target.Status); err != nil {
			return err
		}
		if err := s.revokeCredentials(ctx, tx, target); err != nil {
			return err
		}
		return cleanupUnsentMail(ctx, tx, target)
	})
}

// Restore returns a deleted account to its pre-delete status. Rows deleted
// before v0.7 (deleted_from_status NULL) restore to disabled. newEmail may be
// empty; when the original email is already owned by another live account the
// caller must supply a different address.
//
// Restoring an account to active can make an old, unblocked and unexpired
// direct link work again. The confirmation UI is responsible for warning the
// administrator; the service does not change link_version.
func (s *Service) Restore(ctx context.Context, actorID, targetID int64, newEmail string) (*store.User, error) {
	return s.mutate(ctx, targetID, func(tx *store.Tx, target *store.User) error {
		if target.DeletedAt == nil {
			return ErrInvalidState
		}
		restoreStatus := restoredStatus(target.DeletedFromStatus)

		email := normalizeEmail(newEmail)
		if email != "" {
			if !validEmail(email) {
				return ErrInvalidEmail
			}
			if err := checkEmailAvailable(ctx, tx, target.ID, email); err != nil {
				return err
			}
			if err := tx.Users().SetEmail(ctx, target.ID, email); err != nil {
				if store.IsUniqueViolation(err) {
					return fmt.Errorf("%w: %s", ErrEmailConflict, email)
				}
				return err
			}
		} else if err := checkEmailAvailable(ctx, tx, target.ID, target.Email); err != nil {
			if errors.Is(err, ErrEmailConflict) {
				return fmt.Errorf("%w: 原邮箱 %s 已被其他账号占用，请提交新邮箱", ErrEmailConflict, target.Email)
			}
			return err
		}

		var disabledAt *int64
		if restoreStatus == "disabled" {
			now := s.now()
			disabledAt = &now
		}
		if err := tx.Users().Restore(ctx, target.ID, restoreStatus, disabledAt); err != nil {
			if store.IsUniqueViolation(err) {
				return fmt.Errorf("%w: %s", ErrEmailConflict, email)
			}
			return err
		}
		return s.revokeCredentials(ctx, tx, target)
	})
}

// BlockLink sets admin_blocked. It leaves link_version and user_enabled as they
// are, so unblocking restores the same URL when the account is otherwise
// usable. Deleted accounts cannot be blocked.
func (s *Service) BlockLink(ctx context.Context, actorID, targetID int64) (*store.User, error) {
	return s.mutate(ctx, targetID, func(tx *store.Tx, target *store.User) error {
		if target.DeletedAt != nil {
			return ErrInvalidState
		}
		return tx.Users().SetLinkBlocked(ctx, target.ID, true)
	})
}

// UnblockLink clears admin_blocked. Users cannot clear it themselves; only this
// administrator path does.
func (s *Service) UnblockLink(ctx context.Context, actorID, targetID int64) (*store.User, error) {
	return s.mutate(ctx, targetID, func(tx *store.Tx, target *store.User) error {
		if target.DeletedAt != nil {
			return ErrInvalidState
		}
		return tx.Users().SetLinkBlocked(ctx, target.ID, false)
	})
}

// ChangeEmail updates a regular account's email and revokes the target's
// sessions and unused invite/reset tokens in the same write transaction.
// R3 additionally restricts the target to role=user and writes
// admin.user_email_change when an audit writer is injected.
func (s *Service) ChangeEmail(ctx context.Context, actorID, targetID int64, email string) (*store.User, error) {
	email = normalizeEmail(email)
	if !validEmail(email) {
		return nil, ErrInvalidEmail
	}
	return s.mutate(ctx, targetID, func(tx *store.Tx, target *store.User) error {
		if target.DeletedAt != nil || target.Role != "user" {
			return ErrNotRegularUser
		}
		if target.Email == email {
			return nil
		}
		oldEmail := target.Email
		if err := checkEmailAvailable(ctx, tx, target.ID, email); err != nil {
			return err
		}
		if err := tx.Users().SetEmail(ctx, target.ID, email); err != nil {
			if store.IsUniqueViolation(err) {
				return fmt.Errorf("%w: %s", ErrEmailConflict, email)
			}
			return err
		}
		if err := s.revokeCredentials(ctx, tx, target); err != nil {
			return err
		}
		return s.writeAuditTx(ctx, tx, "web", audit.EventAdminUserEmailChange, actorID, "admin", "user", fmt.Sprintf("%d", target.ID), audit.ResultSuccess, "", map[string]any{
			"old":              oldEmail,
			"new":              email,
			"sessions_revoked": true,
		})
	})
}

// SetRole changes an account role. Demoting the last active administrator is
// rejected inside the same write transaction as the update. A real role change
// revokes every target session and unused invite/reset token, including the
// actor's current session when the actor changes their own role; the next
// request then requires a fresh login with the new role.
func (s *Service) SetRole(ctx context.Context, actorID, targetID int64, role string) (*store.User, error) {
	if role != "admin" && role != "user" {
		return nil, ErrInvalidRole
	}
	return s.mutate(ctx, targetID, func(tx *store.Tx, target *store.User) error {
		if target.Role == role {
			return nil
		}
		if role != "admin" {
			if err := guardLastAdmin(ctx, tx, target); err != nil {
				return err
			}
		}
		if err := tx.Users().SetRole(ctx, target.ID, role); err != nil {
			return err
		}
		return s.revokeCredentials(ctx, tx, target)
	})
}

// mutate runs fn against a freshly read target inside BEGIN IMMEDIATE and
// returns the row as stored after the mutation.
func (s *Service) mutate(ctx context.Context, targetID int64, fn func(*store.Tx, *store.User) error) (*store.User, error) {
	var updated *store.User
	err := s.st.InTxImmediate(ctx, func(tx *store.Tx) error {
		target, err := tx.Users().GetByIDAny(ctx, targetID)
		if err != nil {
			return err
		}
		if err := fn(tx, target); err != nil {
			return err
		}
		updated, err = tx.Users().GetByIDAny(ctx, targetID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

func (s *Service) revokeCredentials(ctx context.Context, tx *store.Tx, user *store.User) error {
	if err := s.revokeSessions(ctx, tx, user); err != nil {
		return err
	}
	return s.revokeTokens(ctx, tx, user)
}

func deleteSessions(ctx context.Context, tx *store.Tx, user *store.User) error {
	return tx.Sessions().DeleteByUser(ctx, user.ID, nil)
}

func invalidateTokens(ctx context.Context, tx *store.Tx, user *store.User) error {
	for _, purpose := range []string{auth.TokenPurposeInvite, auth.TokenPurposeReset} {
		if err := tx.Tokens().InvalidateUserPurpose(ctx, user.ID, purpose); err != nil {
			return err
		}
	}
	return nil
}

func guardLastAdmin(ctx context.Context, tx *store.Tx, target *store.User) error {
	if target == nil || target.Role != "admin" || target.Status != "active" || target.DeletedAt != nil {
		return nil
	}
	others, err := tx.Users().CountActiveAdmins(ctx, target.ID)
	if err != nil {
		return err
	}
	if others == 0 {
		return ErrLastAdmin
	}
	return nil
}

func checkEmailAvailable(ctx context.Context, tx *store.Tx, targetID int64, email string) error {
	other, err := tx.Users().GetByEmail(ctx, email)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if other.ID != targetID {
		return fmt.Errorf("%w: %s", ErrEmailConflict, email)
	}
	return nil
}

func cleanupUnsentMail(ctx context.Context, tx *store.Tx, target *store.User) error {
	templates := []string{"invite", "reset"}
	if _, err := tx.Emails().DeleteUnsentByUser(ctx, target.ID, templates); err != nil {
		return err
	}
	// Rows written before v0.7 have no user_id. Clean them only when the email
	// is not shared with another live account, so a new account's pending
	// invite is never removed by deleting its predecessor.
	other, err := tx.Users().GetByEmail(ctx, target.Email)
	switch {
	case err == nil && other.ID != target.ID:
		return nil
	case errors.Is(err, store.ErrNotFound):
		_, err = tx.Emails().DeleteUnsentByEmail(ctx, target.Email, templates)
		return err
	case err != nil:
		return err
	default:
		return nil
	}
}

func restoredStatus(from *string) string {
	if from == nil {
		return "disabled"
	}
	switch *from {
	case "invited", "active", "disabled":
		return *from
	default:
		return "disabled"
	}
}

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func validEmail(email string) bool {
	addr, err := mail.ParseAddress(email)
	return err == nil && strings.EqualFold(addr.Address, email)
}
