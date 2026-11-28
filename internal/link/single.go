package link

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"jms2c/internal/audit"
	"jms2c/internal/store"
)

// ErrArtifactNotFound 表示 token 有效但目标产物不存在或无当前版本。
// 下载层统一映射 404，不向客户端区分原因。
var ErrArtifactNotFound = errors.New("link: artifact not found")

// AuditWriter 是 SingleService 在同一事务内写审计的最小接口。
type AuditWriter interface {
	WriteEntry(ctx context.Context, e *audit.Entry) error
	WriteEntryTx(ctx context.Context, tx *store.Tx, e *audit.Entry) error
}

// SingleService 实现 R3 的一人一条链接模型：token 只由 users.link_version
// 派生，不再读取 user_links。旧的 Service 保留给 v0.8 多链接路由，
// 两者在同一进程内可以并存，直到 W3 停用旧路由。
type SingleService struct {
	mgr   *Manager
	st    *store.Store
	audit AuditWriter
}

// NewSingleService 创建 R3 单链接服务。rec 可为 nil（不写审计）。
func NewSingleService(mgr *Manager, st *store.Store, rec AuditWriter) *SingleService {
	return &SingleService{mgr: mgr, st: st, audit: rec}
}

// TokenForUser 返回用户当前的 u{userID}.{version}.{hmac} token。
func (s *SingleService) TokenForUser(u *store.User) string {
	if s == nil || s.mgr == nil || u == nil || u.Role != "user" {
		return ""
	}
	return s.mgr.Token(u.ID, u.LinkVersion)
}

// ValidateUserToken 校验 R3 单链接 token：
// 长度 -> HMAC/格式 -> 账号存在 -> role=user -> 版本 -> status=active。
// 调用方对下载统一返回 404，错误值只用于审计 reason。
func (s *SingleService) ValidateUserToken(ctx context.Context, token string) (*store.User, error) {
	if s == nil || s.mgr == nil || s.st == nil {
		return nil, ErrInvalidToken
	}
	if token == "" || len(token) > 512 {
		return nil, ErrInvalidToken
	}
	userID, version, ok := s.mgr.Parse(token)
	if !ok {
		return nil, ErrInvalidToken
	}
	u, err := s.st.Users().GetByID(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrInvalidToken
		}
		return nil, err
	}
	if u.Role != "user" {
		return nil, ErrInvalidToken
	}
	if version != u.LinkVersion {
		return nil, ErrStaleToken
	}
	if u.Status != "active" {
		return nil, ErrAccountInactive
	}
	return u, nil
}

// ValidateUserTokenForDownload 在账号校验通过后按 slug 解析当前产物。
// slug 长度在查库前拒绝；产物不存在或没有当前版本返回 ErrArtifactNotFound。
func (s *SingleService) ValidateUserTokenForDownload(ctx context.Context, token, slug string) (*store.User, *store.Artifact, error) {
	if slug == "" || len(slug) > 128 {
		return nil, nil, ErrInvalidToken
	}
	u, err := s.ValidateUserToken(ctx, token)
	if err != nil {
		return nil, nil, err
	}
	a, err := s.st.Artifacts().GetBySlug(ctx, slug)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, ErrArtifactNotFound
		}
		return nil, nil, err
	}
	if a.CurrentVersionID == nil {
		return nil, nil, ErrArtifactNotFound
	}
	return u, a, nil
}

// Rotate 递增普通用户的 link_version。旧版本立即失效；写入 link.rotate
// 审计（target_type=link，target_id=用户 ID）。目标不是普通用户返回
// ErrForbidden，供 Web 层映射 404。
func (s *SingleService) Rotate(ctx context.Context, actorID, targetID int64) error {
	if s == nil || s.st == nil {
		return fmt.Errorf("link: single service not configured")
	}
	return s.st.InTxImmediate(ctx, func(tx *store.Tx) error {
		target, err := tx.Users().GetByIDAny(ctx, targetID)
		if err != nil {
			return err
		}
		if target.Role != "user" || target.DeletedAt != nil {
			return ErrForbidden
		}
		oldVersion := target.LinkVersion
		if err := tx.Users().RotateLinkVersion(ctx, targetID); err != nil {
			return err
		}
		if s.audit == nil {
			return nil
		}
		role := "system"
		if actorID > 0 {
			role = "admin"
			if actorID == targetID {
				role = "user"
			} else if actor, err := tx.Users().GetByIDAny(ctx, actorID); err == nil && actor.Role == "user" {
				role = "user"
			}
		}
		e := audit.NewEntry(nil, "", "", "")
		e.SetSource("web").
			SetType(audit.EventLinkRotate).
			SetTarget("link", strconv.FormatInt(targetID, 10), "").
			SetResult(audit.ResultSuccess).
			SetBusiness("old_version", oldVersion).
			SetBusiness("new_version", oldVersion+1)
		if actorID > 0 {
			e.SetActor(&actorID, role, "", "")
		} else {
			e.SetActor(nil, role, "", "")
		}
		e.Finalize(0, 0, 0)
		return s.audit.WriteEntryTx(ctx, tx, e)
	})
}
