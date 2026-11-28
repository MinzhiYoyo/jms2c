package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
)

const (
	TokenPurposeInvite = "invite"
	TokenPurposeReset  = "reset"
)

func randomBase64URL(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func NewToken() (string, error)     { return randomBase64URL(32) }
func NewSessionID() (string, error) { return randomBase64URL(32) }
func NewCSRFToken() (string, error) { return randomBase64URL(32) }

func HashToken(raw string) []byte {
	h := sha256.Sum256([]byte(raw))
	return h[:]
}

func HashSessionID(raw string) []byte {
	h := sha256.Sum256([]byte(raw))
	return h[:]
}

func ValidateCSRF(sessionToken, submitted string) bool {
	if sessionToken == "" || submitted == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(sessionToken), []byte(submitted)) == 1
}
