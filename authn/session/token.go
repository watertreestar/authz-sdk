package session

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"unicode"
)

const opaqueTokenEntropyBytes = 32

// GenerateOpaqueToken generates a cryptographically random opaque session token
// and its lowercase hex SHA-256 digest.
//
// Usage: send plaintext to the browser cookie or client; persist and query only
// hash (for example as session.Record.ID) in host storage. Never store plaintext.
func GenerateOpaqueToken() (plaintext string, hash string, err error) {
	buf := make([]byte, opaqueTokenEntropyBytes)
	if _, err = rand.Read(buf); err != nil {
		return "", "", err
	}
	defer clear(buf)
	plaintext = base64.RawURLEncoding.EncodeToString(buf)
	hash, err = HashOpaqueToken(plaintext)
	if err != nil {
		return "", "", err
	}
	return plaintext, hash, nil
}

// HashOpaqueToken computes the lowercase hex SHA-256 digest of a non-empty
// opaque session token plaintext that contains no whitespace or control
// characters. Persist and look up only the returned hash (e.g. as
// session.Record.ID), never the plaintext sent in a browser cookie.
func HashOpaqueToken(plaintext string) (string, error) {
	if err := validateOpaqueTokenPlaintext(plaintext); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:]), nil
}

// HashOpaqueTokenWithKey computes the lowercase hex HMAC-SHA256 digest of an
// opaque session token plaintext using a non-empty server-side pepper.
// Issue plaintext to the browser cookie/client and store only the returned hash
// in persistence or as session.Record.ID.
func HashOpaqueTokenWithKey(plaintext string, pepper []byte) (string, error) {
	if len(pepper) == 0 {
		return "", ErrInvalid
	}
	if err := validateOpaqueTokenPlaintext(plaintext); err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, pepper)
	_, _ = mac.Write([]byte(plaintext))
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// VerifyOpaqueToken compares plaintext against an expected lowercase hex
// SHA-256 digest in constant time.
func VerifyOpaqueToken(plaintext, expectedHash string) bool {
	if expectedHash == "" {
		return false
	}
	actual, err := HashOpaqueToken(plaintext)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(actual), []byte(expectedHash)) == 1
}

// VerifyOpaqueTokenWithKey compares plaintext against an expected lowercase hex
// HMAC-SHA256 digest using pepper in constant time.
func VerifyOpaqueTokenWithKey(plaintext, expectedHash string, pepper []byte) bool {
	if expectedHash == "" {
		return false
	}
	actual, err := HashOpaqueTokenWithKey(plaintext, pepper)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(actual), []byte(expectedHash)) == 1
}

func validateOpaqueTokenPlaintext(plaintext string) error {
	if plaintext == "" || strings.TrimSpace(plaintext) != plaintext {
		return ErrInvalid
	}
	for _, r := range plaintext {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return ErrInvalid
		}
	}
	return nil
}
