package totp

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxIssuerRunes = 32
	// Algorithm is the HMAC algorithm advertised in otpauth URIs.
	Algorithm = "SHA1"
)

// URI builds an otpauth://totp/{issuer}:{account} URI with the standard
// parameters. issuer must be 1-32 characters without control characters and
// account must be non-empty. Values are URL-escaped by net/url.
func URI(issuer, account, secret string) (string, error) {
	issuer = strings.TrimSpace(issuer)
	account = strings.TrimSpace(account)

	if issuer == "" {
		return "", errors.New("totp: issuer is required")
	}
	if utf8.RuneCountInString(issuer) > maxIssuerRunes {
		return "", fmt.Errorf("totp: issuer must be at most %d characters", maxIssuerRunes)
	}
	if strings.ContainsFunc(issuer, unicode.IsControl) {
		return "", errors.New("totp: issuer must not contain control characters")
	}
	if account == "" {
		return "", errors.New("totp: account is required")
	}
	if strings.ContainsFunc(account, unicode.IsControl) {
		return "", errors.New("totp: account must not contain control characters")
	}

	key, err := decodeSecret(secret)
	if err != nil {
		return "", err
	}

	u := &url.URL{
		Scheme: "otpauth",
		Host:   "totp",
		Path:   "/" + issuer + ":" + account,
	}
	query := url.Values{}
	query.Set("secret", base32NoPadding.EncodeToString(key))
	query.Set("issuer", issuer)
	query.Set("algorithm", Algorithm)
	query.Set("digits", fmt.Sprintf("%d", Digits))
	query.Set("period", fmt.Sprintf("%d", Period))
	u.RawQuery = query.Encode()
	return u.String(), nil
}
