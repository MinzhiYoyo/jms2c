// Package authkey manages the data/auth.key file and the cryptographic
// primitives that depend on it (AES-256-GCM and recovery-code hashing).
package authkey

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"jms2c/internal/secretfile"
)

// KeySize is the required length of data/auth.key and of all AES-256 keys.
const KeySize = 32

// LoadOrCreate reads the 32-byte key at path. When the file does not exist it
// generates a new random key and publishes it atomically with file mode 0600.
// Existing files are never overwritten. Symlinks and non-regular files are
// rejected. Errors never contain key material.
func LoadOrCreate(path string) ([]byte, error) {
	key, err := Load(path)
	if err == nil {
		return key, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("authkey: create data directory: %w", err)
	}

	key = make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("authkey: generate key: %w", err)
	}
	if err := publish(path, key); err != nil {
		if errors.Is(err, fs.ErrExist) {
			// Another process created the key first; use that key.
			return Load(path)
		}
		return nil, err
	}
	return key, nil
}

// Load reads the key at path, requiring a regular file of exactly KeySize
// bytes. Symlinks, non-regular files and files with group/other permissions
// are rejected by the shared secretfile policy.
func Load(path string) ([]byte, error) {
	data, err := secretfile.Read(path)
	if err != nil {
		return nil, fmt.Errorf("authkey: load key file: %w", err)
	}
	if len(data) != KeySize {
		return nil, fmt.Errorf("authkey: key file %s must be %d bytes (got %d)", path, KeySize, len(data))
	}
	return data, nil
}

// publish writes key to a temporary file in the target directory and then
// exposes it at path without ever overwriting an existing file.
func publish(path string, key []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".auth.key-*")
	if err != nil {
		return fmt.Errorf("authkey: create temporary key file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("authkey: set key permissions: %w", err)
	}
	if _, err := tmp.Write(key); err != nil {
		tmp.Close()
		return fmt.Errorf("authkey: write temporary key file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("authkey: sync temporary key file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("authkey: close temporary key file: %w", err)
	}

	if err := os.Link(tmpName, path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return err
		}
		// Filesystems without hard-link support: fall back to O_EXCL.
		return publishExclusive(path, key)
	}
	return nil
}

// publishExclusive creates path only if it does not already exist.
func publishExclusive(path string, key []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("authkey: create key file: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(path)
		}
	}()

	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("authkey: set key permissions: %w", err)
	}
	if _, err := f.Write(key); err != nil {
		return fmt.Errorf("authkey: write key file: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("authkey: sync key file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("authkey: close key file: %w", err)
	}
	ok = true
	return nil
}
