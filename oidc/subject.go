package oidc

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
)

// PublicSubject is a stable, non-pairwise subject shared by ID Token/UserInfo.
// Changing the issuer or this projection is an identity migration. This hash
// prevents tuple ambiguity/collisions; it is not secrecy for guessable IDs.
func PublicSubject(issuer, tenant, account string) (string, error) {
	if !secureURL(issuer) || strings.TrimSpace(tenant) == "" || strings.TrimSpace(account) == "" {
		return "", ErrInvalid
	}
	b, _ := json.Marshal([]string{issuer, tenant, account})
	sum := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}
