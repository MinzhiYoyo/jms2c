// Package secretfile reads credential files with one shared permission policy:
// the path must be a regular file, must not be a symlink, and on POSIX systems
// must not grant any group or other access.
package secretfile

import (
	"fmt"
	"os"
	"runtime"
	"strings"
)

// Read returns the contents of a secret file after validating its type and
// permissions. Errors contain the path and a failure category only; file
// contents and symlink targets are never included.
func Read(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("secret file %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("secret file %s: symlinks are not allowed", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("secret file %s: must be a regular file", path)
	}
	if runtime.GOOS != "windows" {
		perm := info.Mode().Perm()
		if perm&0o077 != 0 {
			return nil, fmt.Errorf("secret file %s: permissions must be 0600, group/other access is not allowed", path)
		}
		if perm&0o400 == 0 {
			return nil, fmt.Errorf("secret file %s: permissions must allow the owner to read it", path)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("secret file %s: read failed: %w", path, err)
	}
	return data, nil
}

// ReadTrimmed is Read with leading and trailing whitespace removed. It is used
// for line-oriented credential files such as SMTP passwords and S3 keys.
func ReadTrimmed(path string) (string, error) {
	data, err := Read(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}
