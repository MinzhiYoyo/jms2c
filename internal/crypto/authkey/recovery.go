package authkey

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

const (
	// RecoveryCodeBytes is the entropy per recovery code.
	RecoveryCodeBytes = 10
	// RecoveryCodeLength is the canonical number of characters per code.
	RecoveryCodeLength = 16
	recoveryVersion    = "v1"
)

// crockford encodes 5-bit groups without padding. Crockford Base32 omits
// I, L, O and U; NormalizeRecoveryCode maps the ambiguous characters.
var crockford = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

// NewRecoveryCodes returns n unique recovery codes in XXXX-XXXX-XXXX-XXXX
// display form. Each code carries 80 bits of randomness.
func NewRecoveryCodes(n int) ([]string, error) {
	if n <= 0 {
		return nil, fmt.Errorf("authkey: recovery code count must be positive")
	}

	codes := make([]string, 0, n)
	seen := make(map[string]struct{}, n)
	for len(codes) < n {
		raw := make([]byte, RecoveryCodeBytes)
		if _, err := rand.Read(raw); err != nil {
			return nil, fmt.Errorf("authkey: generate recovery code: %w", err)
		}
		code := crockford.EncodeToString(raw)
		if _, ok := seen[code]; ok {
			continue
		}
		seen[code] = struct{}{}
		codes = append(codes, formatRecoveryCode(code))
	}
	return codes, nil
}

// NormalizeRecoveryCode removes spaces and hyphens, uppercases the input and
// maps the ambiguous Crockford characters I/L to 1 and O to 0.
func NormalizeRecoveryCode(code string) string {
	var b strings.Builder
	b.Grow(len(code))
	for _, r := range strings.ToUpper(code) {
		switch {
		case r == '-' || unicode.IsSpace(r):
			continue
		case r == 'I' || r == 'L':
			b.WriteByte('1')
		case r == 'O':
			b.WriteByte('0')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// HashRecoveryCode returns HMAC-SHA256(auth key,
// "recovery|v1|{userID}|{normalized code}").
func HashRecoveryCode(key []byte, userID int64, code string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("recovery|" + recoveryVersion + "|"))
	mac.Write([]byte(strconv.FormatInt(userID, 10)))
	mac.Write([]byte("|"))
	mac.Write([]byte(NormalizeRecoveryCode(code)))
	return mac.Sum(nil)
}

// EqualRecoveryHash compares two recovery-code hashes in constant time.
func EqualRecoveryHash(a, b []byte) bool {
	return hmac.Equal(a, b)
}

func formatRecoveryCode(code string) string {
	var b strings.Builder
	b.Grow(RecoveryCodeLength + 3)
	for i := 0; i < len(code); i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(code[i : i+4])
	}
	return b.String()
}
