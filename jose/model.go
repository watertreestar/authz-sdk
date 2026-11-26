// Package jose implements the SDK's asymmetric compact JWT profile.
// It performs no key storage, network access, or revocation persistence.
package jose

import (
	"context"
	authn "github.com/watertreestar/authz-sdk/authn"
	"time"

	root "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/keyring"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

var (
	ErrMalformedToken         = sdkerr.New(sdkerr.CodeTokenInvalid, sdkerr.ClassUnauthenticated, "malformed jwt")
	ErrUnsupportedAlgorithm   = sdkerr.New(sdkerr.CodeTokenInvalid, sdkerr.ClassUnauthenticated, "unsupported jwt algorithm")
	ErrInvalidSignature       = sdkerr.New(sdkerr.CodeTokenInvalid, sdkerr.ClassUnauthenticated, "invalid jwt signature")
	ErrInvalidClaims          = sdkerr.New(sdkerr.CodeTokenInvalid, sdkerr.ClassUnauthenticated, "invalid jwt claims")
	ErrKeyUnavailable         = sdkerr.New(sdkerr.CodeTokenUnavailable, sdkerr.ClassUnavailable, "jwt key unavailable")
	ErrTokenRejected          = sdkerr.New(sdkerr.CodeTokenInvalid, sdkerr.ClassUnauthenticated, "jwt rejected by status validator")
	ErrTokenStatusUnavailable = sdkerr.New(sdkerr.CodeTokenUnavailable, sdkerr.ClassUnavailable, "jwt status validator unavailable")
)

type Claims struct {
	CredentialProfile       string
	SessionID               string
	RefreshFamilyID         string
	Issuer                  string
	Subject                 authn.Principal
	Audience                []string
	Scopes                  []string
	TokenID                 string
	AppID                   string
	ClientID                string
	Nonce                   string
	DelegationID            string
	AppGrantID              string
	IssuedAt                time.Time
	NotBefore               time.Time
	ExpiresAt               time.Time
	AuthenticatedAt         time.Time
	AuthenticationMethods   []string
	AuthenticationAssurance int
	AuthenticationVersion   uint64
}

type TokenStatusValidator interface {
	ValidateToken(context.Context, Claims) error
}

type TokenStatusValidatorFunc func(context.Context, Claims) error

func (f TokenStatusValidatorFunc) ValidateToken(ctx context.Context, claims Claims) error {
	return f(ctx, claims)
}

// AppGrantStatusValidator marks a status validator that checks current
// AppGrant state for tokens carrying app_grant_id. A generic revocation
// validator is not sufficient for that claim.
type AppGrantStatusValidator interface {
	TokenStatusValidator
	ValidatesAppGrantTokens()
}

type header struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Type      string `json:"typ"`
}

type actorClaim struct {
	SubjectType string         `json:"principal_type"`
	SubjectID   string         `json:"sub"`
	TenantID    string         `json:"tid"`
	Attributes  map[string]any `json:"attributes,omitempty"`
}

type wireClaims struct {
	CredentialProfile       string         `json:"credential_profile,omitempty"`
	SessionID               string         `json:"sid,omitempty"`
	RefreshFamilyID         string         `json:"refresh_family_id,omitempty"`
	Issuer                  string         `json:"iss"`
	SubjectID               string         `json:"sub"`
	Audience                audienceClaim  `json:"aud"`
	ExpiresAt               int64          `json:"exp"`
	NotBefore               int64          `json:"nbf"`
	IssuedAt                int64          `json:"iat"`
	TokenID                 string         `json:"jti"`
	TenantID                string         `json:"tid"`
	AppID                   string         `json:"app_id,omitempty"`
	ClientID                string         `json:"client_id,omitempty"`
	Nonce                   string         `json:"nonce,omitempty"`
	DelegationID            string         `json:"delegation_id,omitempty"`
	AppGrantID              string         `json:"app_grant_id,omitempty"`
	SubjectType             string         `json:"principal_type"`
	Scopes                  []string       `json:"scopes,omitempty"`
	Attributes              map[string]any `json:"attributes,omitempty"`
	Actor                   *actorClaim    `json:"actor,omitempty"`
	AuthenticatedAt         int64          `json:"auth_time,omitempty"`
	AuthenticationMethods   []string       `json:"amr,omitempty"`
	AuthenticationAssurance int            `json:"assurance,omitempty"`
	AuthenticationVersion   uint64         `json:"auth_version,omitempty"`
}

func claimsFromIdentity(identity root.TokenIdentity) Claims {
	return Claims{
		CredentialProfile: identity.CredentialProfile, SessionID: identity.SessionID, RefreshFamilyID: identity.RefreshFamilyID,
		Issuer:                  identity.Issuer,
		Subject:                 identity.Subject,
		Audience:                append([]string(nil), identity.Audience...),
		Scopes:                  append([]string(nil), identity.Scopes...),
		TokenID:                 identity.TokenID,
		AppID:                   identity.AppID,
		ClientID:                identity.ClientID,
		Nonce:                   identity.Nonce,
		DelegationID:            identity.DelegationID,
		AppGrantID:              identity.AppGrantID,
		IssuedAt:                identity.IssuedAt,
		NotBefore:               identity.NotBefore,
		ExpiresAt:               identity.ExpiresAt,
		AuthenticatedAt:         identity.AuthenticatedAt,
		AuthenticationMethods:   append([]string(nil), identity.AuthenticationMethods...),
		AuthenticationAssurance: identity.AuthenticationAssurance,
		AuthenticationVersion:   identity.AuthenticationVersion,
	}
}

func identityFromWire(wire wireClaims) root.TokenIdentity {
	subject := authn.Principal{
		Type:       authn.PrincipalType(wire.SubjectType),
		ID:         wire.SubjectID,
		TenantID:   wire.TenantID,
		Attributes: cloneMap(wire.Attributes),
	}
	if wire.Actor != nil {
		subject.Actor = &authn.Principal{
			Type:       authn.PrincipalType(wire.Actor.SubjectType),
			ID:         wire.Actor.SubjectID,
			TenantID:   wire.Actor.TenantID,
			Attributes: cloneMap(wire.Actor.Attributes),
		}
	}
	identity := root.TokenIdentity{
		CredentialProfile: wire.CredentialProfile, SessionID: wire.SessionID, RefreshFamilyID: wire.RefreshFamilyID,
		Subject:                 subject,
		Scopes:                  append([]string(nil), wire.Scopes...),
		Audience:                append([]string(nil), wire.Audience...),
		Issuer:                  wire.Issuer,
		AppID:                   wire.AppID,
		ClientID:                wire.ClientID,
		Nonce:                   wire.Nonce,
		TokenID:                 wire.TokenID,
		DelegationID:            wire.DelegationID,
		AppGrantID:              wire.AppGrantID,
		IssuedAt:                time.Unix(wire.IssuedAt, 0).UTC(),
		NotBefore:               time.Unix(wire.NotBefore, 0).UTC(),
		ExpiresAt:               time.Unix(wire.ExpiresAt, 0).UTC(),
		AuthenticationMethods:   append([]string(nil), wire.AuthenticationMethods...),
		AuthenticationAssurance: wire.AuthenticationAssurance,
		AuthenticationVersion:   wire.AuthenticationVersion,
	}
	if wire.AuthenticatedAt > 0 {
		identity.AuthenticatedAt = time.Unix(wire.AuthenticatedAt, 0).UTC()
	}
	return identity
}

func allowed(algorithm keyring.Algorithm, algorithms map[keyring.Algorithm]struct{}) bool {
	_, ok := algorithms[algorithm]
	return ok
}

func cloneMap(values map[string]any) map[string]any {
	if values == nil {
		return nil
	}
	out := make(map[string]any, len(values))
	for key, value := range values {
		out[key] = value
	}
	return out
}
