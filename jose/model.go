// Package jose implements the SDK's asymmetric compact JWT profile.
// It performs no key storage, network access, or revocation persistence.
package jose

import (
	"context"
	"errors"
	"time"

	root "authz-sdk"
	"authz-sdk/keyring"
)

var (
	ErrMalformedToken       = errors.New("malformed jwt")
	ErrUnsupportedAlgorithm = errors.New("unsupported jwt algorithm")
	ErrInvalidSignature     = errors.New("invalid jwt signature")
	ErrInvalidClaims        = errors.New("invalid jwt claims")
	ErrKeyUnavailable       = errors.New("jwt key unavailable")
	ErrTokenRejected        = errors.New("jwt rejected by status validator")
)

type Claims struct {
	Issuer                string
	Subject               root.Subject
	Audience              []string
	Scopes                []string
	TokenID               string
	IssuedAt              time.Time
	NotBefore             time.Time
	ExpiresAt             time.Time
	AuthenticationVersion uint64
}

type TokenStatusValidator interface {
	ValidateToken(context.Context, Claims) error
}

type TokenStatusValidatorFunc func(context.Context, Claims) error

func (f TokenStatusValidatorFunc) ValidateToken(ctx context.Context, claims Claims) error {
	return f(ctx, claims)
}

type header struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Type      string `json:"typ"`
}

type actorClaim struct {
	SubjectType string            `json:"principal_type"`
	SubjectID   string            `json:"sub"`
	TenantID    string            `json:"tid"`
	Attributes  map[string]string `json:"attributes,omitempty"`
}

type wireClaims struct {
	Issuer                string            `json:"iss"`
	SubjectID             string            `json:"sub"`
	Audience              audienceClaim     `json:"aud"`
	ExpiresAt             int64             `json:"exp"`
	NotBefore             int64             `json:"nbf"`
	IssuedAt              int64             `json:"iat"`
	TokenID               string            `json:"jti"`
	TenantID              string            `json:"tid"`
	SubjectType           string            `json:"principal_type"`
	Scopes                []string          `json:"scopes,omitempty"`
	Attributes            map[string]string `json:"attributes,omitempty"`
	Actor                 *actorClaim       `json:"actor,omitempty"`
	AuthenticationVersion uint64            `json:"auth_version,omitempty"`
}

func claimsFromIdentity(identity root.TokenIdentity) Claims {
	return Claims{
		Issuer:                identity.Issuer,
		Subject:               identity.Subject,
		Audience:              append([]string(nil), identity.Audience...),
		Scopes:                append([]string(nil), identity.Scopes...),
		TokenID:               identity.TokenID,
		IssuedAt:              identity.IssuedAt,
		NotBefore:             identity.NotBefore,
		ExpiresAt:             identity.ExpiresAt,
		AuthenticationVersion: identity.AuthenticationVersion,
	}
}

func identityFromWire(wire wireClaims) root.TokenIdentity {
	subject := root.Subject{
		Type:       root.SubjectType(wire.SubjectType),
		ID:         wire.SubjectID,
		TenantID:   wire.TenantID,
		Attributes: cloneMap(wire.Attributes),
	}
	if wire.Actor != nil {
		subject.Actor = &root.Subject{
			Type:       root.SubjectType(wire.Actor.SubjectType),
			ID:         wire.Actor.SubjectID,
			TenantID:   wire.Actor.TenantID,
			Attributes: cloneMap(wire.Actor.Attributes),
		}
	}
	return root.TokenIdentity{
		Subject:               subject,
		Scopes:                append([]string(nil), wire.Scopes...),
		Audience:              append([]string(nil), wire.Audience...),
		Issuer:                wire.Issuer,
		TokenID:               wire.TokenID,
		IssuedAt:              time.Unix(wire.IssuedAt, 0).UTC(),
		NotBefore:             time.Unix(wire.NotBefore, 0).UTC(),
		ExpiresAt:             time.Unix(wire.ExpiresAt, 0).UTC(),
		AuthenticationVersion: wire.AuthenticationVersion,
	}
}

func allowed(algorithm keyring.Algorithm, algorithms map[keyring.Algorithm]struct{}) bool {
	_, ok := algorithms[algorithm]
	return ok
}

func cloneMap(values map[string]string) map[string]string {
	if values == nil {
		return nil
	}
	out := make(map[string]string, len(values))
	for key, value := range values {
		out[key] = value
	}
	return out
}
