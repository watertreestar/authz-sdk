package oidc

import (
	"context"
	"errors"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/jose"
	"github.com/watertreestar/authz-sdk/oauthflow"
)

// IDTokenFromIntent accepts only a validated authorization-code exchange intent.
// Refresh-token issuance must not reuse an original authorization nonce.
func IDTokenFromIntent(issuer string, intent oauthflow.TokenIssueIntent, sessionID, acr string) (jose.IDTokenClaims, error) {
	if !has(intent.Scopes, "openid") || intent.TenantID == "" || intent.ClientID == "" || intent.SubjectID == "" || intent.AuthenticatedAt.IsZero() || len(intent.AuthenticationMethods) == 0 || intent.AuthenticationAssurance <= 0 {
		return jose.IDTokenClaims{}, ErrInvalid
	}
	subject, err := PublicSubject(issuer, intent.TenantID, intent.SubjectID)
	if err != nil {
		return jose.IDTokenClaims{}, err
	}
	c := jose.NewIDTokenClaims(subject, intent.ClientID, intent.AuthenticatedAt)
	c.Issuer = issuer
	c.Nonce, c.SessionID, c.ACR, c.AMR = intent.Nonce, sessionID, acr, append([]string(nil), intent.AuthenticationMethods...)
	return c, nil
}

// UserInfoSource returns attributes already filtered by tenant, consent and
// current account policy. The SDK supplies the canonical public subject.
// The source must not derive tenant/subject from untrusted request parameters.
type UserInfoSource interface {
	UserInfo(context.Context, core.TokenIdentity) (map[string]any, error)
}
type UserInfoService struct {
	Verifier core.TokenVerifier
	Source   UserInfoSource
	Audience string
	Issuer   string
	Clock    func() time.Time
}

func (s UserInfoService) Get(ctx context.Context, accessToken string) (map[string]any, error) {
	if s.Verifier == nil || s.Source == nil || s.Audience == "" || !secureURL(s.Issuer) {
		return nil, ErrInvalid
	}
	identity, err := s.Verifier.VerifyToken(ctx, accessToken, s.Audience)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if s.Clock != nil {
		now = s.Clock()
	}
	if identity.Issuer != s.Issuer || identity.Validate(s.Audience, now) != nil || identity.Subject.TenantID == "" || identity.Subject.Type != authn.PrincipalUser || identity.Subject.Actor != nil || !has(identity.Scopes, "openid") {
		return nil, ErrInvalidToken
	}
	attrs, err := s.Source.UserInfo(ctx, identity)
	if err != nil {
		return nil, err
	}
	subject, err := PublicSubject(s.Issuer, identity.Subject.TenantID, identity.Subject.ID)
	if err != nil {
		return nil, err
	}
	result := map[string]any{"sub": subject}
	// OIDC scope-to-claim allowlist; no arbitrary account attributes escape.
	allowed := map[string][]string{
		"profile": {"name", "family_name", "given_name", "middle_name", "nickname", "preferred_username", "profile", "picture", "website", "gender", "birthdate", "zoneinfo", "locale", "updated_at"},
		"email":   {"email", "email_verified"}, "phone": {"phone_number", "phone_number_verified"}, "address": {"address"},
	}
	for scope, keys := range allowed {
		if has(identity.Scopes, scope) {
			for _, k := range keys {
				if value, ok := attrs[k]; ok {
					result[k] = value
				}
			}
		}
	}
	return result, nil
}

// Caller is trusted authentication evidence, supplied by the host AFTER client
// authentication. Never bind this structure directly from HTTP input.
type Caller struct{ ClientID, TenantID string }
type Operation string

const (
	OperationRevoke     Operation = "revocation"
	OperationIntrospect Operation = "introspection"
)

// TokenBackend must authenticate opaque/JWT material, check live status and
// enforce caller authorization before returning any information. Revoke must
// atomically re-check ownership and persist invalidation, including refresh
// family policy. This also allows introspection by authorized resource servers.
// Unknown/expired/revoked/unauthorized tokens return ErrUnknownToken; outages
// return a different error and MUST NOT be disguised as inactive/success.
type TokenBackend interface {
	Authorize(context.Context, Caller, Operation) error
	Introspect(context.Context, Caller, string, string) (TokenInfo, error)
	Revoke(context.Context, Caller, string, string) error
}

var ErrUnknownToken = errors.New("unknown or inaccessible token")

type TokenInfo struct {
	Active    bool     `json:"active"`
	Scope     string   `json:"scope,omitempty"`
	ClientID  string   `json:"client_id,omitempty"`
	Subject   string   `json:"sub,omitempty"`
	Audience  []string `json:"aud,omitempty"`
	Issuer    string   `json:"iss,omitempty"`
	TokenType string   `json:"token_type,omitempty"`
	ExpiresAt int64    `json:"exp,omitempty"`
	IssuedAt  int64    `json:"iat,omitempty"`
	NotBefore int64    `json:"nbf,omitempty"`
	TokenID   string   `json:"jti,omitempty"`
}
type TokenService struct {
	Backend TokenBackend
	Clock   func() time.Time
}

func validTokenRequest(c Caller, token, hint string) bool {
	// Hints are advisory. Unknown hints are ignored by the backend, not rejected.
	return c.ClientID != "" && c.TenantID != "" && token != "" && len(token) <= 1024*1024 && len(hint) <= 128
}
func (s TokenService) Revoke(ctx context.Context, c Caller, token, hint string) error {
	if s.Backend == nil || !validTokenRequest(c, token, hint) {
		return ErrInvalid
	}
	if err := s.Backend.Authorize(ctx, c, OperationRevoke); err != nil {
		return err
	}
	err := s.Backend.Revoke(ctx, c, token, hint)
	if errors.Is(err, ErrUnknownToken) {
		return nil
	}
	return err
}
func (s TokenService) Introspect(ctx context.Context, c Caller, token, hint string) (TokenInfo, error) {
	if s.Backend == nil || !validTokenRequest(c, token, hint) {
		return TokenInfo{}, ErrInvalid
	}
	if err := s.Backend.Authorize(ctx, c, OperationIntrospect); err != nil {
		return TokenInfo{}, err
	}
	info, err := s.Backend.Introspect(ctx, c, token, hint)
	if errors.Is(err, ErrUnknownToken) {
		return TokenInfo{}, nil
	}
	if err != nil {
		return TokenInfo{}, err
	}
	now := time.Now()
	if s.Clock != nil {
		now = s.Clock()
	}
	if !info.Active || info.ExpiresAt <= now.Unix() || info.NotBefore > now.Unix() {
		return TokenInfo{}, nil
	}
	return info, nil
}
