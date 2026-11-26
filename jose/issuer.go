package jose

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	authn "github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/sdkerr"
	"strings"
	"time"

	root "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/keyring"
)

type IssuerConfig struct {
	RequireUserSession bool
	Issuer             string
	Algorithm          keyring.Algorithm
	Keys               keyring.SigningKeyProvider
	MaxTokenTTL        time.Duration
	Clock              func() time.Time
	IDGenerator        func() (string, error)
}

type Issuer struct {
	config IssuerConfig
}

func NewIssuer(config IssuerConfig) (*Issuer, error) {
	config.Issuer = strings.TrimSpace(config.Issuer)
	if config.Issuer == "" || config.Keys == nil || config.MaxTokenTTL <= 0 {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	if config.Algorithm != keyring.AlgorithmEdDSA && config.Algorithm != keyring.AlgorithmRS256 {
		return nil, ErrUnsupportedAlgorithm
	}
	if config.Clock == nil {
		config.Clock = time.Now
	}
	if config.IDGenerator == nil {
		config.IDGenerator = randomID
	}
	return &Issuer{config: config}, nil
}

func (i *Issuer) IssueToken(ctx context.Context, request root.TokenIssueRequest) (root.IssuedToken, error) {
	now := i.config.Clock().UTC().Truncate(time.Second)
	if request.TTL <= 0 || request.TTL > i.config.MaxTokenTTL {
		return root.IssuedToken{}, fmt.Errorf("%w: invalid token lifetime", ErrInvalidClaims)
	}
	identity := request.Identity
	// Online evaluations are request-local verification results, never issuance input.
	identity.Lifecycle = nil
	if identity.Issuer != "" && identity.Issuer != i.config.Issuer {
		return root.IssuedToken{}, fmt.Errorf("%w: issuer mismatch", ErrInvalidClaims)
	}
	identity.Issuer = i.config.Issuer
	identity.IssuedAt = now
	if identity.NotBefore.IsZero() {
		identity.NotBefore = now
	} else {
		identity.NotBefore = identity.NotBefore.UTC().Truncate(time.Second)
	}
	requestedExpiry := now.Add(request.TTL).UTC().Truncate(time.Second)
	if identity.ExpiresAt.IsZero() || requestedExpiry.Before(identity.ExpiresAt) {
		identity.ExpiresAt = requestedExpiry
	} else {
		identity.ExpiresAt = identity.ExpiresAt.UTC().Truncate(time.Second)
	}
	if err := validateUserProfile(identity, i.config.RequireUserSession); err != nil {
		return root.IssuedToken{}, err
	}
	if err := validateIdentity(identity, now, i.config.MaxTokenTTL); err != nil {
		return root.IssuedToken{}, err
	}
	if identity.TokenID == "" {
		id, err := i.config.IDGenerator()
		if err != nil {
			return root.IssuedToken{}, fmt.Errorf("generate token id: %w", err)
		}
		if strings.TrimSpace(id) == "" {
			return root.IssuedToken{}, fmt.Errorf("%w: generated token id is empty", ErrInvalidClaims)
		}
		identity.TokenID = id
	}

	key, signer, err := i.config.Keys.ActiveSigningKey(ctx, i.config.Issuer)
	if err != nil || signer == nil {
		return root.IssuedToken{}, ErrKeyUnavailable
	}
	if key.Issuer != i.config.Issuer || key.Algorithm != i.config.Algorithm || !key.CanSign(now) {
		return root.IssuedToken{}, ErrKeyUnavailable
	}
	if identity.IssuedAt.Before(key.NotBefore) || !identity.IssuedAt.Before(key.SignUntil) {
		return root.IssuedToken{}, ErrKeyUnavailable
	}
	if identity.ExpiresAt.After(key.VerifyUntil) {
		return root.IssuedToken{}, fmt.Errorf("%w: token exceeds key verification window", ErrInvalidClaims)
	}
	if err := validateSigner(signer, key.Algorithm); err != nil {
		return root.IssuedToken{}, err
	}

	protected, err := json.Marshal(header{Algorithm: string(key.Algorithm), KeyID: key.ID, Type: "JWT"})
	if err != nil {
		return root.IssuedToken{}, err
	}
	payload, err := json.Marshal(wireFromIdentity(identity))
	if err != nil {
		return root.IssuedToken{}, err
	}
	protectedPart := base64.RawURLEncoding.EncodeToString(protected)
	payloadPart := base64.RawURLEncoding.EncodeToString(payload)
	signingInput := []byte(protectedPart + "." + payloadPart)
	signature, err := sign(signer, key.Algorithm, signingInput)
	if err != nil {
		return root.IssuedToken{}, fmt.Errorf("sign jwt: %w", err)
	}
	value := string(signingInput) + "." + base64.RawURLEncoding.EncodeToString(signature)
	return root.IssuedToken{Value: value, Identity: identity}, nil
}

func validateIdentity(identity root.TokenIdentity, now time.Time, maxTTL time.Duration) error {
	if identity.Subject.Type != authn.PrincipalUser && identity.Subject.Type != authn.PrincipalService ||
		strings.TrimSpace(identity.Subject.ID) == "" || strings.TrimSpace(identity.Subject.TenantID) == "" ||
		len(identity.Audience) == 0 || !identity.ExpiresAt.After(identity.NotBefore) ||
		identity.ExpiresAt.Sub(identity.IssuedAt) > maxTTL || identity.NotBefore.Before(identity.IssuedAt) {
		return ErrInvalidClaims
	}
	if !uniqueNonEmpty(identity.Audience) || !uniqueNonEmpty(identity.Scopes) {
		return ErrInvalidClaims
	}
	if identity.AuthenticationAssurance <= 0 || identity.AuthenticatedAt.IsZero() || len(identity.AuthenticationMethods) == 0 || !uniqueNonEmpty(identity.AuthenticationMethods) {
		return ErrInvalidClaims
	}
	if !identity.AuthenticatedAt.IsZero() && identity.AuthenticatedAt.After(now) {
		return ErrInvalidClaims
	}
	if identity.Subject.Actor != nil {
		actor := identity.Subject.Actor
		if actor.Type != authn.PrincipalService || actor.ID == "" || actor.TenantID != identity.Subject.TenantID {
			return ErrInvalidClaims
		}
	}
	if identity.ExpiresAt.Sub(now) > maxTTL {
		return ErrInvalidClaims
	}
	return nil
}

func uniqueNonEmpty(values []string) bool {
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if strings.TrimSpace(value) == "" {
			return false
		}
		if _, exists := seen[value]; exists {
			return false
		}
		seen[value] = struct{}{}
	}
	return true
}

func validateSigner(signer crypto.Signer, algorithm keyring.Algorithm) error {
	switch public := signer.Public().(type) {
	case ed25519.PublicKey:
		if algorithm != keyring.AlgorithmEdDSA || len(public) != ed25519.PublicKeySize {
			return ErrKeyUnavailable
		}
	case *rsa.PublicKey:
		if algorithm != keyring.AlgorithmRS256 || public == nil || public.N == nil || public.N.BitLen() < 2048 || public.E < 3 || public.E%2 == 0 {
			return ErrKeyUnavailable
		}
	default:
		return ErrKeyUnavailable
	}
	return nil
}

func sign(signer crypto.Signer, algorithm keyring.Algorithm, input []byte) ([]byte, error) {
	switch algorithm {
	case keyring.AlgorithmEdDSA:
		return signer.Sign(rand.Reader, input, crypto.Hash(0))
	case keyring.AlgorithmRS256:
		digest := sha256.Sum256(input)
		return signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	default:
		return nil, ErrUnsupportedAlgorithm
	}
}

func wireFromIdentity(identity root.TokenIdentity) wireClaims {
	wire := wireClaims{
		CredentialProfile: identity.CredentialProfile, SessionID: identity.SessionID, RefreshFamilyID: identity.RefreshFamilyID,
		Issuer:                  identity.Issuer,
		SubjectID:               identity.Subject.ID,
		Audience:                append(audienceClaim(nil), identity.Audience...),
		ExpiresAt:               identity.ExpiresAt.Unix(),
		NotBefore:               identity.NotBefore.Unix(),
		IssuedAt:                identity.IssuedAt.Unix(),
		TokenID:                 identity.TokenID,
		TenantID:                identity.Subject.TenantID,
		AppID:                   identity.AppID,
		ClientID:                identity.ClientID,
		Nonce:                   identity.Nonce,
		DelegationID:            identity.DelegationID,
		AppGrantID:              identity.AppGrantID,
		SubjectType:             string(identity.Subject.Type),
		Scopes:                  append([]string(nil), identity.Scopes...),
		Attributes:              cloneMap(identity.Subject.Attributes),
		AuthenticationMethods:   append([]string(nil), identity.AuthenticationMethods...),
		AuthenticationAssurance: identity.AuthenticationAssurance,
		AuthenticationVersion:   identity.AuthenticationVersion,
	}
	if !identity.AuthenticatedAt.IsZero() {
		wire.AuthenticatedAt = identity.AuthenticatedAt.UTC().Truncate(time.Second).Unix()
	}
	if identity.Subject.Actor != nil {
		wire.Actor = &actorClaim{
			SubjectType: string(identity.Subject.Actor.Type),
			SubjectID:   identity.Subject.Actor.ID,
			TenantID:    identity.Subject.Actor.TenantID,
			Attributes:  cloneMap(identity.Subject.Actor.Attributes),
		}
	}
	return wire
}

func randomID() (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}
