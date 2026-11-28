package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// R3 账号仓储：单管理员 + users.link_version 单链接模型。
// 这些方法只做增量补充，旧的多链接与生命周期方法保持不变。

// EnsureAdmin 保证系统只有一个管理员。
//   - 没有管理员时，用 email/passwordHash 创建 active 管理员并返回 created=true；
//   - 已有管理员时，把 id 最小的一行更新为 email（若不同）并恢复 active，
//     其余 admin 行降为 user；password_hash 永不覆盖，返回 created=false。
func (r *userRepo) EnsureAdmin(ctx context.Context, email, passwordHash string) (bool, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return false, fmt.Errorf("admin email is empty")
	}

	admin, err := r.GetAdmin(ctx)
	switch {
	case errors.Is(err, ErrNotFound):
		now := unixNow()
		_, err = r.db.ExecContext(ctx,
			`INSERT INTO users (email, name, password_hash, role, status, link_version, created_at, updated_at)
			 VALUES (?, ?, ?, 'admin', 'active', 1, ?, ?)`,
			email, "管理员", passwordHash, now, now)
		if err != nil {
			if IsUniqueViolation(err) {
				return false, fmt.Errorf("%w: %s", ErrEmailConflict, email)
			}
			return false, err
		}
		return true, nil
	case err != nil:
		return false, err
	}

	// 先更新保留管理员，避免降级其他 admin 后邮箱冲突导致半完成状态。
	if admin.Email != email || admin.Status != "active" || admin.DisabledAt != nil {
		_, err = r.db.ExecContext(ctx,
			`UPDATE users
			 SET email=?, status='active', disabled_at=NULL, updated_at=unixepoch()
			 WHERE id=? AND role='admin'`,
			email, admin.ID)
		if err != nil {
			if IsUniqueViolation(err) {
				return false, fmt.Errorf("%w: %s", ErrEmailConflict, email)
			}
			return false, err
		}
	}
	if _, err := r.db.ExecContext(ctx,
		`UPDATE users SET role='user', updated_at=unixepoch()
		 WHERE role='admin' AND id<>?`, admin.ID); err != nil {
		return false, err
	}
	return false, nil
}

// GetAdmin 返回 id 最小且未软删除的管理员。
func (r *userRepo) GetAdmin(ctx context.Context) (*User, error) {
	row := r.db.QueryRowContext(ctx,
		userCols+` FROM users WHERE role='admin' AND deleted_at IS NULL ORDER BY id LIMIT 1`)
	return scanUser(row)
}

// CountRegularUsers 统计全部普通用户（含 disabled），管理员不计入上限。
func (r *userRepo) CountRegularUsers(ctx context.Context) (int, error) {
	var count int
	err := r.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM users WHERE role='user' AND deleted_at IS NULL`).Scan(&count)
	return count, err
}

// CreateRegularUser 创建 active 普通用户，角色固定 user，链接版本从 1 开始。
func (r *userRepo) CreateRegularUser(ctx context.Context, email, name, passwordHash string) (User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	name = strings.TrimSpace(name)
	now := unixNow()
	res, err := r.db.ExecContext(ctx,
		`INSERT INTO users (email, name, password_hash, role, status, link_version, created_at, updated_at)
		 VALUES (?, ?, ?, 'user', 'active', 1, ?, ?)`,
		email, name, passwordHash, now, now)
	if err != nil {
		if IsUniqueViolation(err) {
			return User{}, fmt.Errorf("%w: %s", ErrEmailConflict, email)
		}
		return User{}, err
	}
	id, _ := res.LastInsertId()
	u, err := r.GetByID(ctx, id)
	if err != nil {
		return User{}, err
	}
	return *u, nil
}

// ListRegularUsers 按 id 升序返回未软删除的普通用户。
func (r *userRepo) ListRegularUsers(ctx context.Context) ([]User, error) {
	rows, err := r.db.QueryContext(ctx,
		userCols+` FROM users WHERE role='user' AND deleted_at IS NULL ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []User
	for rows.Next() {
		u, err := scanUserRows(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *u)
	}
	return list, rows.Err()
}

// SetPasswordHash 只更新密码哈希，不改变状态或激活标记。
func (r *userRepo) SetPasswordHash(ctx context.Context, id int64, hash string) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE users SET password_hash=?, updated_at=unixepoch() WHERE id=?`, hash, id)
	return err
}

// RotateLinkVersion 递增普通用户的链接版本；目标不是普通用户时返回 ErrNotFound。
func (r *userRepo) RotateLinkVersion(ctx context.Context, id int64) error {
	res, err := r.db.ExecContext(ctx,
		`UPDATE users
		 SET link_version=link_version+1, last_rotated_at=unixepoch(), updated_at=unixepoch()
		 WHERE id=? AND role='user' AND deleted_at IS NULL`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
