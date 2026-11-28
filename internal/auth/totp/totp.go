// Package totp implements RFC 6238 time-based one-time passwords using
// HMAC-SHA1 with 6 digits, a 30-second period and a +/-1 step window.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// SecretBytes is the raw entropy generated for new secrets.
	SecretBytes = 20
	// Digits is the number of decimal digits in a code.
	Digits = 6
	// Period is the time step in seconds.
	Period = 30
	// Window is the number of steps accepted before and after the current one.
	Window = 1
)

// ErrInvalidSecret reports a malformed Base32 secret. The error never includes
// the secret itself.
var ErrInvalidSecret = errors.New("totp: invalid secret")

var base32NoPadding = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateSecret returns a new 20-byte secret encoded as unpadded Base32.
func GenerateSecret() (string, error) {
	raw := make([]byte, SecretBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("totp: generate secret: %w", err)
	}
	return base32NoPadding.EncodeToString(raw), nil
}

// Code returns the 6-digit code for secret at time t.
func Code(secret string, t time.Time) (string, error) {
	key, err := decodeSecret(secret)
	if err != nil {
		return "", err
	}
	return hotp(key, Step(t)), nil
}

// Validate checks code against the current time step and its immediate
// neighbours. It returns the matched step and whether the code is usable.
// A step is only usable when it is greater than lastUsedStep, which prevents
// replaying a previously accepted code. Malformed codes are rejected without
// an error; only an invalid secret produces an error.
func Validate(secret, code string, now time.Time, lastUsedStep int64) (step int64, ok bool, err error) {
	key, err := decodeSecret(secret)
	if err != nil {
		return 0, false, err
	}

	submitted := strings.TrimSpace(code)
	if len(submitted) != Digits {
		return 0, false, nil
	}
	for i := 0; i < Digits; i++ {
		if submitted[i] < '0' || submitted[i] > '9' {
			return 0, false, nil
		}
	}

	current := Step(now)
	var matched int64
	found := 0
	for delta := -Window; delta <= Window; delta++ {
		candidate := current + int64(delta)
		expected := hotp(key, candidate)
		equal := subtle.ConstantTimeCompare([]byte(expected), []byte(submitted))
		// Keep the highest matching step to make replay protection strict
		// even if two adjacent steps produce the same code.
		matched = int64(subtle.ConstantTimeSelect(equal, int(candidate), int(matched)))
		found |= equal
	}
	if found == 0 {
		return 0, false, nil
	}
	if matched <= lastUsedStep {
		return matched, false, nil
	}
	return matched, true, nil
}

// Step returns the TOTP time step for t, flooring negative timestamps.
func Step(t time.Time) int64 {
	seconds := t.Unix()
	step := seconds / Period
	if seconds < 0 && seconds%Period != 0 {
		step--
	}
	return step
}

func decodeSecret(secret string) ([]byte, error) {
	normalized := strings.ToUpper(strings.TrimSpace(secret))
	normalized = strings.ReplaceAll(normalized, " ", "")
	normalized = strings.TrimRight(normalized, "=")
	if normalized == "" {
		return nil, ErrInvalidSecret
	}
	raw, err := base32NoPadding.DecodeString(normalized)
	if err != nil || len(raw) == 0 {
		return nil, ErrInvalidSecret
	}
	return raw, nil
}

func hotp(key []byte, counter int64) string {
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], uint64(counter))

	mac := hmac.New(sha1.New, key)
	mac.Write(message[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	value := (uint32(sum[offset])&0x7f)<<24 |
		uint32(sum[offset+1])<<16 |
		uint32(sum[offset+2])<<8 |
		uint32(sum[offset+3])
	return fmt.Sprintf("%0*d", Digits, value%1_000_000)
}
