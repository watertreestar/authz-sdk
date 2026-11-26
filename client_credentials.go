package authz

import (
	"context"
	"fmt"
	authn "github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/lifetime"
	"github.com/watertreestar/authz-sdk/sdkerr"
	"reflect"
	"slices"
	"strings"
	"time"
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
		return nil, sdkerr.ErrInvalidConfiguration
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
	authenticationMethod := request.Credential.Type
	if authenticationMethod == "" {
		authenticationMethod = "client_secret"
	}
	// JWT NumericDate claims have second precision. Keep authentication time on
	// the same boundary so the JOSE issuer does not interpret sub-second skew as
	// evidence from the future.
	issuedAt := s.now().Truncate(time.Second)
	identity := TokenIdentity{
		Subject:                 authn.Principal{Type: authn.PrincipalService, ID: client.ID, TenantID: client.TenantID, Attributes: clientPrincipalAttributes(client.Attributes)},
		ClientID:                client.ID,
		Scopes:                  scopes,
		Audience:                []string{request.Audience},
		ExpiresAt:               issuedAt.Add(policy.AccessTokenTTL),
		AuthenticatedAt:         issuedAt,
		AuthenticationMethods:   []string{authenticationMethod},
		AuthenticationAssurance: 1,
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
	// A complete identity returned by the issuer must not rewrite any security
	// boundary selected before signing. Only issuance metadata and a shorter
	// expiration are issuer-owned.
	if signed.Subject.ID != "" {
		if !sameTokenSubject(signed.Subject, base.Subject) {
			return TokenIdentity{}, fmt.Errorf("%w: issuer changed token subject", ErrTokenIssuance)
		}
		if !slices.Equal(signed.Scopes, base.Scopes) || !slices.Equal(signed.Audience, base.Audience) ||
			signed.AppID != base.AppID || signed.ClientID != base.ClientID || signed.Nonce != base.Nonce || signed.DelegationID != base.DelegationID || signed.AppGrantID != base.AppGrantID ||
			!signed.AuthenticatedAt.Equal(base.AuthenticatedAt) ||
			!slices.Equal(signed.AuthenticationMethods, base.AuthenticationMethods) ||
			signed.AuthenticationAssurance != base.AuthenticationAssurance {
			return TokenIdentity{}, fmt.Errorf("%w: issuer changed token security boundaries", ErrTokenIssuance)
		}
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

// FinalizeIssuedToken merges issuer-owned metadata without allowing an issuer
// implementation to rewrite security boundaries selected before signing.
func FinalizeIssuedToken(base TokenIdentity, issued IssuedToken) (IssuedToken, error) {
	identity, err := mergeIssuedIdentity(base, issued.Identity)
	if err != nil {
		return IssuedToken{}, err
	}
	issued.Identity = identity
	return issued, nil
}

func sameTokenSubject(left, right authn.Principal) bool {
	if left.Type != right.Type || left.ID != right.ID || left.TenantID != right.TenantID || !reflect.DeepEqual(left.Attributes, right.Attributes) {
		return false
	}
	if left.Actor == nil || right.Actor == nil {
		return left.Actor == nil && right.Actor == nil
	}
	return sameTokenSubject(*left.Actor, *right.Actor)
}

func clientPrincipalAttributes(values map[string]string) map[string]any {
	out := make(map[string]any, len(values))
	for key, value := range values {
		out[key] = value
	}
	return out
}
