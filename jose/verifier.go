package jose

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	authn "github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/sdkerr"
	"strings"
	"time"

	root "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/keyring"
)

type VerifierConfig struct {
	RequireUserSession bool
	LifecycleResolver  loginstate.Resolver
	Issuer             string
	AllowedAlgorithms  []keyring.Algorithm
	Keys               keyring.VerificationKeyResolver
	MaxTokenTTL        time.Duration
	ClockSkew          time.Duration
	MaxTokenSize       int
	Clock              func() time.Time
	StatusValidator    TokenStatusValidator
}

type Verifier struct {
	config     VerifierConfig
	algorithms map[keyring.Algorithm]struct{}
}

func NewVerifier(config VerifierConfig) (*Verifier, error) {
	config.Issuer = strings.TrimSpace(config.Issuer)
	if config.RequireUserSession && config.LifecycleResolver == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	if config.Issuer == "" || config.Keys == nil || config.MaxTokenTTL <= 0 || config.ClockSkew < 0 || config.ClockSkew > 5*time.Minute {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	algorithms := make(map[keyring.Algorithm]struct{}, len(config.AllowedAlgorithms))
	for _, algorithm := range config.AllowedAlgorithms {
		if algorithm != keyring.AlgorithmEdDSA && algorithm != keyring.AlgorithmRS256 {
			return nil, ErrUnsupportedAlgorithm
		}
		algorithms[algorithm] = struct{}{}
	}
	if len(algorithms) == 0 {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	if config.MaxTokenSize == 0 {
		config.MaxTokenSize = 16 * 1024
	}
	if config.MaxTokenSize < 512 || config.MaxTokenSize > 1024*1024 {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	if config.Clock == nil {
		config.Clock = time.Now
	}
	return &Verifier{config: config, algorithms: algorithms}, nil
}

func (v *Verifier) VerifyToken(ctx context.Context, rawToken, expectedAudience string) (root.TokenIdentity, error) {
	if len(rawToken) == 0 || len(rawToken) > v.config.MaxTokenSize || strings.TrimSpace(rawToken) != rawToken {
		return root.TokenIdentity{}, ErrMalformedToken
	}
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return root.TokenIdentity{}, ErrMalformedToken
	}
	protected, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		return root.TokenIdentity{}, ErrMalformedToken
	}
	var headerValue header
	if err := strictJSON(protected, &headerValue); err != nil || headerValue.Type != "JWT" || strings.TrimSpace(headerValue.KeyID) == "" {
		return root.TokenIdentity{}, ErrMalformedToken
	}
	algorithm := keyring.Algorithm(headerValue.Algorithm)
	if !allowed(algorithm, v.algorithms) {
		return root.TokenIdentity{}, ErrUnsupportedAlgorithm
	}
	now := v.config.Clock().UTC().Truncate(time.Second)
	key, publicKey, err := v.config.Keys.ResolveVerificationKey(ctx, v.config.Issuer, headerValue.KeyID, headerValue.Algorithm)
	if err != nil || publicKey == nil || key.ID != headerValue.KeyID || key.Issuer != v.config.Issuer || key.Algorithm != algorithm || !key.CanVerify(now) {
		return root.TokenIdentity{}, ErrKeyUnavailable
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil {
		return root.TokenIdentity{}, ErrMalformedToken
	}
	if err := verifySignature(publicKey, algorithm, []byte(parts[0]+"."+parts[1]), signature); err != nil {
		return root.TokenIdentity{}, err
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return root.TokenIdentity{}, ErrMalformedToken
	}
	var wire wireClaims
	if err := strictJSON(payload, &wire); err != nil {
		return root.TokenIdentity{}, ErrMalformedToken
	}
	identity := identityFromWire(wire)
	if err := v.validateClaims(identity, expectedAudience, key, now); err != nil {
		return root.TokenIdentity{}, err
	}
	if err := validateUserProfile(identity, v.config.RequireUserSession); err != nil {
		return root.TokenIdentity{}, err
	}
	if identity.CredentialProfile != "" {
		if v.config.LifecycleResolver == nil {
			return root.TokenIdentity{}, ErrTokenRejected
		}
		access := userAccess(identity)
		snapshot, err := v.config.LifecycleResolver.ResolveLifecycle(ctx, access.Clone())
		if err != nil {
			if sdkerr.ClassOf(err) == sdkerr.ClassUnauthenticated {
				return root.TokenIdentity{}, ErrTokenRejected
			}
			// Unclassified host failures are outages, not evidence that a
			// credential is invalid. Never disguise a broken store as 401.
			return root.TokenIdentity{}, ErrTokenStatusUnavailable
		}
		evaluation, err := loginstate.EvaluateLifecycle(access, snapshot, now)
		if err != nil {
			return root.TokenIdentity{}, ErrTokenRejected
		}
		identity.Lifecycle = &evaluation
	}
	claims := claimsFromIdentity(identity)
	if claims.AppGrantID != "" {
		if _, ok := v.config.StatusValidator.(AppGrantStatusValidator); !ok {
			return root.TokenIdentity{}, ErrTokenRejected
		}
	}
	if v.config.StatusValidator != nil {
		if err := v.config.StatusValidator.ValidateToken(ctx, claims); err != nil {
			if sdkerr.ClassOf(err) == sdkerr.ClassUnavailable {
				return root.TokenIdentity{}, ErrTokenStatusUnavailable
			}
			return root.TokenIdentity{}, fmt.Errorf("%w", ErrTokenRejected)
		}
	}
	return identity, nil
}

func (v *Verifier) validateClaims(identity root.TokenIdentity, expectedAudience string, key keyring.Key, now time.Time) error {
	skew := v.config.ClockSkew
	if identity.Issuer != v.config.Issuer || identity.TokenID == "" || identity.IssuedAt.Unix() <= 0 || identity.NotBefore.Unix() <= 0 || identity.ExpiresAt.Unix() <= 0 {
		return ErrInvalidClaims
	}
	if identity.Subject.Type != authn.PrincipalUser && identity.Subject.Type != authn.PrincipalService || identity.Subject.ID == "" || identity.Subject.TenantID == "" {
		return ErrInvalidClaims
	}
	if len(identity.Audience) == 0 || (expectedAudience != "" && !contains(identity.Audience, expectedAudience)) {
		return ErrInvalidClaims
	}
	if !uniqueNonEmpty(identity.Audience) || !uniqueNonEmpty(identity.Scopes) {
		return ErrInvalidClaims
	}
	if identity.AuthenticationAssurance <= 0 || identity.AuthenticatedAt.IsZero() || len(identity.AuthenticationMethods) == 0 || !uniqueNonEmpty(identity.AuthenticationMethods) {
		return ErrInvalidClaims
	}
	if !identity.AuthenticatedAt.IsZero() && (identity.AuthenticatedAt.After(now.Add(skew)) || identity.AuthenticatedAt.After(identity.ExpiresAt)) {
		return ErrInvalidClaims
	}
	if identity.Subject.Actor != nil {
		actor := identity.Subject.Actor
		if actor.Type != authn.PrincipalService || actor.ID == "" || actor.TenantID != identity.Subject.TenantID {
			return ErrInvalidClaims
		}
	}
	if !now.Before(identity.ExpiresAt.Add(skew)) || now.Add(skew).Before(identity.NotBefore) || now.Add(skew).Before(identity.IssuedAt) {
		return ErrInvalidClaims
	}
	if identity.NotBefore.Before(identity.IssuedAt) || !identity.ExpiresAt.After(identity.NotBefore) || identity.ExpiresAt.Sub(identity.IssuedAt) > v.config.MaxTokenTTL {
		return ErrInvalidClaims
	}
	if identity.IssuedAt.Add(skew).Before(key.NotBefore) || !identity.IssuedAt.Before(key.SignUntil.Add(skew)) {
		return ErrInvalidClaims
	}
	return nil
}

func verifySignature(publicKey any, algorithm keyring.Algorithm, input, signature []byte) error {
	switch algorithm {
	case keyring.AlgorithmEdDSA:
		key, ok := publicKey.(ed25519.PublicKey)
		if !ok || len(key) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize || !ed25519.Verify(key, input, signature) {
			return ErrInvalidSignature
		}
	case keyring.AlgorithmRS256:
		key, ok := publicKey.(*rsa.PublicKey)
		if !ok || key == nil || key.N == nil || key.N.BitLen() < 2048 || key.E < 3 || key.E%2 == 0 {
			return ErrKeyUnavailable
		}
		digest := sha256.Sum256(input)
		if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature); err != nil {
			return ErrInvalidSignature
		}
	default:
		return ErrUnsupportedAlgorithm
	}
	return nil
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
