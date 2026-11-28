package config

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"jms2c/internal/secretfile"
)

// EnsureKeys loads or creates the 32-byte link and privacy keys under data.dir.
func EnsureKeys(dataDir string) (linkKey, privacyKey []byte, err error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("创建数据目录失败：%w", err)
	}
	linkKey, err = loadOrCreateKey(filepath.Join(dataDir, "link.key"))
	if err != nil {
		return nil, nil, err
	}
	privacyKey, err = loadOrCreateKey(filepath.Join(dataDir, "privacy.key"))
	if err != nil {
		return nil, nil, err
	}
	return linkKey, privacyKey, nil
}

func loadOrCreateKey(path string) ([]byte, error) {
	data, err := secretfile.Read(path)
	if err == nil {
		if len(data) != 32 {
			return nil, fmt.Errorf("密钥文件 %s 长度必须是 32 字节（当前 %d）", path, len(data))
		}
		return data, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("读取密钥文件失败：%w", err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("生成密钥失败：%w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return loadOrCreateKey(path)
		}
		return nil, fmt.Errorf("创建密钥文件 %s 失败：%w", path, err)
	}
	if _, err := f.Write(key); err != nil {
		f.Close()
		os.Remove(path)
		return nil, fmt.Errorf("写入密钥文件 %s 失败：%w", path, err)
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return nil, fmt.Errorf("关闭密钥文件 %s 失败：%w", path, err)
	}
	_ = os.Chmod(path, 0o600)
	return key, nil
}

// RotateLinkKey replaces link.key with a fresh 32-byte key. All existing links
// become invalid immediately.
func RotateLinkKey(dataDir string) ([]byte, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("创建数据目录失败：%w", err)
	}
	path := filepath.Join(dataDir, "link.key")
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("生成密钥失败：%w", err)
	}
	tmp, err := os.CreateTemp(dataDir, ".link.key-*")
	if err != nil {
		return nil, fmt.Errorf("创建临时密钥文件失败：%w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(key); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("写入临时密钥文件失败：%w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("设置密钥权限失败：%w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("关闭临时密钥文件失败：%w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return nil, fmt.Errorf("替换密钥文件失败：%w", err)
	}
	_ = os.Chmod(path, 0o600)
	return key, nil
}

// SMTPPassword resolves the SMTP password from the configured file or env var.
func (c *Config) SMTPPassword() (string, error) {
	if c.SMTP.PasswordFile != "" {
		pw, err := secretfile.ReadTrimmed(c.ResolvePath(c.SMTP.PasswordFile))
		if err != nil {
			return "", fmt.Errorf("读取 smtp.password_file 失败：%w", err)
		}
		return pw, nil
	}
	env := c.SMTP.PasswordEnv
	if env == "" {
		env = "JMS2C_SMTP_PASSWORD"
	}
	return os.Getenv(env), nil
}

func (c *Config) SMTPConfigured() bool { return c.SMTP.Host != "" }
