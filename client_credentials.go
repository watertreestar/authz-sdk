package authz

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"authz-sdk/authn/lifetime"
)

type ClientCredential struct {
	ClientID string
	Type     string
	Value    string
}

type ClientCredentialVerifier interface {
	VerifyClientCredential(ctx context.Context, credential ClientCredential) (Client, error)
}

type AccessTokenRequest struct {
	Credential ClientCredential
	Audience   string
	Scopes     []string
}

type TokenIssueRequest struct {
	Identity TokenIdentity
	TTL      time.Duration
}

type IssuedToken struct {
	Value    string
	Identity TokenIdentity
}

type TokenIssuer interface {
	IssueToken(ctx context.Context, request TokenIssueRequest) (IssuedToken, error)
}

type ClientCredentialsService struct {
	registry *Registry
	verifier ClientCredentialVerifier
	issuer   TokenIssuer
	resolver lifetime.Resolver
	policies []lifetime.Policy
	now      func() time.Time
}

func NewClientCredentialsService(registry *Registry, verifier ClientCredentialVerifier, issuer TokenIssuer, policies ...lifetime.Policy) (*ClientCredentialsService, error) {
	if registry == nil || verifier == nil || issuer == nil {
		return nil, errors.New("registry, client credential verifier, and token issuer are required")
	}
	return &ClientCredentialsService{registry: registry, verifier: verifier, issuer: issuer, policies: append([]lifetime.Policy(nil), policies...), now: time.Now}, nil
}

func (s *ClientCredentialsService) Exchange(ctx context.Context, request AccessTokenRequest) (IssuedToken, error) {
	if strings.TrimSpace(request.Audience) == "" {
		return IssuedToken{}, fmt.Errorf("%w: audience is required", ErrInvalidClientCredentials)
	}
	client, err := s.verifier.VerifyClientCredential(ctx, request.Credential)
	if err != nil {
		return IssuedToken{}, fmt.Errorf("%w: verification failed", ErrInvalidClientCredentials)
	}
	if request.Credential.ClientID != "" && client.ID != request.Credential.ClientID {
		return IssuedToken{}, ErrInvalidClientCredentials
	}
	scopes, err := s.registry.ResolveClientScopes(client, request.Audience, request.Scopes...)
	if err != nil {
		return IssuedToken{}, err
	}
	policy, err := s.resolver.Resolve(s.policies...)
	if err != nil {
		return IssuedToken{}, err
	}
	if policy.AccessTokenTTL <= 0 {
		return IssuedToken{}, fmt.Errorf("%w: access token ttl is required", ErrTokenIssuance)
	}
	identity := TokenIdentity{
		Subject:   Subject{Type: SubjectService, ID: client.ID, TenantID: client.TenantID, Attributes: cloneStringMap(client.Attributes)},
		Scopes:    scopes,
		Audience:  []string{request.Audience},
		ExpiresAt: s.now().Add(policy.AccessTokenTTL),
	}
	issued, err := s.issuer.IssueToken(ctx, TokenIssueRequest{Identity: identity, TTL: policy.AccessTokenTTL})
	if err != nil {
		return IssuedToken{}, fmt.Errorf("%w: %v", ErrTokenIssuance, err)
	}
	issued.Identity, err = mergeIssuedIdentity(identity, issued.Identity)
	if err != nil {
		return IssuedToken{}, err
	}
	return issued, nil
}

func mergeIssuedIdentity(base, signed TokenIdentity) (TokenIdentity, error) {
	if signed.Subject.ID != "" && (signed.Subject.Type != base.Subject.Type || signed.Subject.ID != base.Subject.ID || signed.Subject.TenantID != base.Subject.TenantID) {
		return TokenIdentity{}, fmt.Errorf("%w: issuer changed token subject", ErrTokenIssuance)
	}
	if !signed.ExpiresAt.IsZero() {
		if signed.ExpiresAt.After(base.ExpiresAt) {
			return TokenIdentity{}, fmt.Errorf("%w: issuer extended token lifetime", ErrTokenIssuance)
		}
		base.ExpiresAt = signed.ExpiresAt
	}
	base.Issuer = signed.Issuer
	base.TokenID = signed.TokenID
	base.IssuedAt = signed.IssuedAt
	base.NotBefore = signed.NotBefore
	base.AuthenticationVersion = signed.AuthenticationVersion
	return base, nil
}

func cloneStringMap(values map[string]string) map[string]string {
	if values == nil {
		return nil
	}
	out := make(map[string]string, len(values))
	for key, value := range values {
		out[key] = value
	}
	return out
}
