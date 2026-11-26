package jose

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/keyring"
)

// IDTokenClaims is a separate OIDC profile, deliberately not TokenIdentity.
// Only the authorization-code flow is supported (no implicit/hybrid flow).
type IDTokenClaims struct {
	Issuer          string        `json:"iss"`
	Subject         string        `json:"sub"`
	Audience        audienceClaim `json:"aud"`
	ExpiresAt       int64         `json:"exp"`
	IssuedAt        int64         `json:"iat"`
	AuthTime        int64         `json:"auth_time,omitempty"`
	Nonce           string        `json:"nonce,omitempty"`
	ACR             string        `json:"acr,omitempty"`
	AMR             []string      `json:"amr,omitempty"`
	AuthorizedParty string        `json:"azp,omitempty"`
	SessionID       string        `json:"sid,omitempty"`
}

// IssueIDToken accepts trusted authentication results, never raw request claims.
// Audience is exactly one client; SDK access-token claims cannot be injected.
func (i *Issuer) IssueIDToken(ctx context.Context, claims IDTokenClaims, ttl time.Duration) (string, error) {
	now := i.config.Clock().UTC().Truncate(time.Second)
	if ttl < time.Second || ttl > i.config.MaxTokenTTL || (claims.Issuer != "" && claims.Issuer != i.config.Issuer) ||
		strings.TrimSpace(claims.Subject) == "" || len(claims.Audience) != 1 || !uniqueNonEmpty(claims.Audience) ||
		claims.AuthTime <= 0 || claims.AuthTime > now.Unix() || (claims.AuthorizedParty != "" && claims.AuthorizedParty != claims.Audience[0]) || !uniqueNonEmpty(claims.AMR) {
		return "", ErrInvalidClaims
	}
	claims.Issuer, claims.IssuedAt, claims.ExpiresAt = i.config.Issuer, now.Unix(), now.Add(ttl).Unix()
	key, signer, err := i.config.Keys.ActiveSigningKey(ctx, i.config.Issuer)
	if err != nil || signer == nil || key.ID == "" || key.Issuer != i.config.Issuer || key.Algorithm != i.config.Algorithm || !key.CanSign(now) || time.Unix(claims.ExpiresAt, 0).After(key.VerifyUntil) {
		return "", ErrKeyUnavailable
	}
	if err := validateSigner(signer, key.Algorithm); err != nil {
		return "", err
	}
	h, _ := json.Marshal(header{Algorithm: string(key.Algorithm), KeyID: key.ID, Type: "JWT"})
	p, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	sig, err := sign(signer, key.Algorithm, []byte(input))
	if err != nil {
		return "", err
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

type IDTokenValidation struct {
	ClientID string
	// Nonce must be the value bound to the original authorization request.
	Nonce string
	// MaxAgeSet distinguishes explicit max_age=0 from an absent limit.
	// Positive MaxAge also enables the check for convenience.
	MaxAgeSet bool
	MaxAge    time.Duration
}

// VerifyIDToken is deliberately separate from VerifyToken. Neither profile
// accepts the other's payload. No network fetch or untrusted jku is followed.
func (v *Verifier) VerifyIDToken(ctx context.Context, raw string, expected IDTokenValidation) (IDTokenClaims, error) {
	var c IDTokenClaims
	if expected.ClientID == "" || expected.MaxAge < 0 || len(raw) > v.config.MaxTokenSize || strings.TrimSpace(raw) != raw {
		return c, ErrMalformedToken
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return c, ErrMalformedToken
	}
	h, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		return c, ErrMalformedToken
	}
	var hdr header
	if strictJSON(h, &hdr) != nil || hdr.Type != "JWT" || hdr.KeyID == "" {
		return c, ErrMalformedToken
	}
	alg := keyring.Algorithm(hdr.Algorithm)
	if !allowed(alg, v.algorithms) {
		return c, ErrUnsupportedAlgorithm
	}
	now := v.config.Clock().UTC().Truncate(time.Second)
	key, pub, err := v.config.Keys.ResolveVerificationKey(ctx, v.config.Issuer, hdr.KeyID, hdr.Algorithm)
	if err != nil || pub == nil || key.ID != hdr.KeyID || key.Issuer != v.config.Issuer || key.Algorithm != alg || !key.CanVerify(now) {
		return c, ErrKeyUnavailable
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil {
		return c, ErrMalformedToken
	}
	if err = verifySignature(pub, alg, []byte(parts[0]+"."+parts[1]), sig); err != nil {
		return c, err
	}
	p, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil || strictJSON(p, &c) != nil {
		return IDTokenClaims{}, ErrMalformedToken
	}
	if c.Issuer != v.config.Issuer || strings.TrimSpace(c.Subject) == "" || len(c.Audience) != 1 || c.Audience[0] != expected.ClientID ||
		(c.AuthorizedParty != "" && c.AuthorizedParty != expected.ClientID) || c.Nonce != expected.Nonce || c.IssuedAt <= 0 || c.ExpiresAt <= c.IssuedAt ||
		time.Unix(c.IssuedAt, 0).After(now.Add(v.config.ClockSkew)) || !now.Before(time.Unix(c.ExpiresAt, 0).Add(v.config.ClockSkew)) ||
		time.Unix(c.ExpiresAt, 0).Sub(time.Unix(c.IssuedAt, 0)) > v.config.MaxTokenTTL || c.AuthTime < 0 || c.AuthTime > c.IssuedAt || !uniqueNonEmpty(c.AMR) ||
		time.Unix(c.ExpiresAt, 0).After(key.VerifyUntil) || time.Unix(c.IssuedAt, 0).Add(v.config.ClockSkew).Before(key.NotBefore) || !time.Unix(c.IssuedAt, 0).Before(key.SignUntil.Add(v.config.ClockSkew)) ||
		((expected.MaxAgeSet || expected.MaxAge > 0) && (c.AuthTime == 0 || now.After(time.Unix(c.AuthTime, 0).Add(expected.MaxAge).Add(v.config.ClockSkew)))) {
		return IDTokenClaims{}, ErrInvalidClaims
	}
	return c, nil
}

// NewIDTokenClaims prevents callers needing the internal audience JSON type.
func NewIDTokenClaims(subject, clientID string, authTime time.Time) IDTokenClaims {
	return IDTokenClaims{Subject: subject, Audience: audienceClaim{clientID}, AuthTime: authTime.Unix()}
}
