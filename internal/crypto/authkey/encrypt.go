package authkey

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
)

// NonceSize is the AES-GCM nonce length used for TOTP secrets.
const NonceSize = 12

// TagSize is the AES-GCM authentication tag length appended to ciphertext.
const TagSize = 16

// AAD builds the additional authenticated data that binds a TOTP secret to a
// key version and user: "totp|v{version}|{userID}".
func AAD(version int, userID int64) []byte {
	return []byte(fmt.Sprintf("totp|v%d|%d", version, userID))
}

// Encrypt seals plaintext with AES-256-GCM. It returns a fresh 12-byte nonce
// and ciphertext with the 16-byte tag appended. AAD must be identical on
// decryption; callers normally build it with AAD.
func Encrypt(key, plaintext, aad []byte) (nonce, ciphertext []byte, err error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, nil, err
	}

	nonce = make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, fmt.Errorf("authkey: generate nonce: %w", err)
	}
	return nonce, gcm.Seal(nil, nonce, plaintext, aad), nil
}

// Decrypt opens ciphertext produced by Encrypt. Authentication failures are
// reported without exposing key material or plaintext.
func Decrypt(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != NonceSize {
		return nil, fmt.Errorf("authkey: nonce must be %d bytes", NonceSize)
	}
	if len(ciphertext) < TagSize {
		return nil, errors.New("authkey: ciphertext is too short")
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, errors.New("authkey: decryption failed")
	}
	return plaintext, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("authkey: key must be %d bytes", KeySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("authkey: init cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("authkey: init gcm: %w", err)
	}
	if gcm.NonceSize() != NonceSize || gcm.Overhead() != TagSize {
		return nil, errors.New("authkey: unexpected AES-GCM parameters")
	}
	return gcm, nil
}
