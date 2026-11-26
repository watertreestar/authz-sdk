package appreg

import (
	"context"
	"fmt"
	authn "github.com/watertreestar/authz-sdk/authn"
	"strings"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/grant"
	"github.com/watertreestar/authz-sdk/jose"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

const maximumClientEvidenceAge = 5 * time.Minute

var (
	ErrAppGrantClientUnavailable = sdkerr.New(sdkerr.CodeAuthUnavailable, sdkerr.ClassUnavailable, "appreg: app grant client verifier unavailable")
	ErrAppGrantStatusUnavailable = sdkerr.New(sdkerr.CodeTokenUnavailable, sdkerr.ClassUnavailable, "appreg: app grant status unavailable")
)

// AppGrantStateResolver loads the current application-registration snapshot
// needed to validate one AppGrant token at request time.
type AppGrantStateResolver interface {
	ResolveAppGrantState(context.Context, string) (State, error)
}

type AppGrantStateResolverFunc func(context.Context, string) (State, error)

func (f AppGrantStateResolverFunc) ResolveAppGrantState(ctx context.Context, grantID string) (State, error) {
	return f(ctx, grantID)
}

// AppGrantTokenStatusValidator adapts current AppGrant state to JOSE runtime
// status validation. Tokens without an AppGrant claim pass through unchanged.
type AppGrantTokenStatusValidator struct {
	resolver AppGrantStateResolver
	now      func() time.Time
}

func NewAppGrantTokenStatusValidator(resolver AppGrantStateResolver, now func() time.Time) (*AppGrantTokenStatusValidator, error) {
	if resolver == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	if now == nil {
		now = time.Now
	}
	return &AppGrantTokenStatusValidator{resolver: resolver, now: now}, nil
}

func (v *AppGrantTokenStatusValidator) ValidateToken(ctx context.Context, claims jose.Claims) error {
	if claims.AppGrantID == "" {
		return nil
	}
	state, err := v.resolver.ResolveAppGrantState(ctx, claims.AppGrantID)
	if err != nil {
		return ErrAppGrantStatusUnavailable
	}
	identity := core.TokenIdentity{
		Subject: claims.Subject, Scopes: append([]string(nil), claims.Scopes...), Audience: append([]string(nil), claims.Audience...),
		Issuer: claims.Issuer, AppID: claims.AppID, ClientID: claims.ClientID, Nonce: claims.Nonce, TokenID: claims.TokenID,
		DelegationID: claims.DelegationID, AppGrantID: claims.AppGrantID, IssuedAt: claims.IssuedAt, NotBefore: claims.NotBefore,
		ExpiresAt: claims.ExpiresAt, AuthenticatedAt: claims.AuthenticatedAt, AuthenticationMethods: append([]string(nil), claims.AuthenticationMethods...),
		AuthenticationAssurance: claims.AuthenticationAssurance, AuthenticationVersion: claims.AuthenticationVersion,
	}
	return ValidateAppGrantToken(state, identity, v.now().UTC())
}

// ValidatesAppGrantTokens marks this validator as enforcing AppGrant runtime
// state for jose.Verifier.
func (*AppGrantTokenStatusValidator) ValidatesAppGrantTokens() {}

// AppGrantClientEvidence is the non-secret result of authenticating the
// consumer application's client. The verifier is owned by the host and must
// validate the actual secret, assertion, mTLS binding, or other credential.
type AppGrantClientEvidence struct {
	ClientID         string
	ConsumerTenantID string
	ConsumerAppID    string
	Method           string
	VerificationID   string
	VerifiedAt       time.Time
	Assurance        int
}

type AppGrantClientVerifier interface {
	VerifyAppGrantClient(context.Context, core.ClientCredential) (AppGrantClientEvidence, error)
}

type AppGrantClientVerifierFunc func(context.Context, core.ClientCredential) (AppGrantClientEvidence, error)

func (f AppGrantClientVerifierFunc) VerifyAppGrantClient(ctx context.Context, credential core.ClientCredential) (AppGrantClientEvidence, error) {
	return f(ctx, credential)
}

type AppGrantAccessTokenRequest struct {
	GrantID          string
	ProviderTenantID string
	ProviderAppID    string
	ConsumerTenantID string
	ConsumerAppID    string
	Credential       core.ClientCredential
	Audience         string
	Permissions      []string
	TTL              time.Duration
}

// AppGrantTokenService authenticates a concrete consumer client and issues a
// token constrained to one active cross-tenant grant. It performs no storage.
type AppGrantTokenService struct {
	verifier AppGrantClientVerifier
	issuer   core.TokenIssuer
	maxTTL   time.Duration
	now      func() time.Time
}

func NewAppGrantTokenService(verifier AppGrantClientVerifier, issuer core.TokenIssuer, maxTTL time.Duration, now func() time.Time) (*AppGrantTokenService, error) {
	if verifier == nil || issuer == nil || maxTTL <= 0 {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	if now == nil {
		now = time.Now
	}
	return &AppGrantTokenService{verifier: verifier, issuer: issuer, maxTTL: maxTTL, now: now}, nil
}

func (s *AppGrantTokenService) Exchange(ctx context.Context, state State, request AppGrantAccessTokenRequest) (core.IssuedToken, error) {
	now := s.now().UTC()
	request.GrantID, request.ProviderTenantID, request.ProviderAppID = strings.TrimSpace(request.GrantID), strings.TrimSpace(request.ProviderTenantID), strings.TrimSpace(request.ProviderAppID)
	request.ConsumerTenantID, request.ConsumerAppID, request.Audience = strings.TrimSpace(request.ConsumerTenantID), strings.TrimSpace(request.ConsumerAppID), strings.TrimSpace(request.Audience)
	request.Permissions = unique(request.Permissions)
	if request.GrantID == "" || request.ProviderTenantID == "" || request.ProviderAppID == "" || request.ConsumerTenantID == "" || request.ConsumerAppID == "" || request.Audience == "" || request.TTL <= 0 || request.TTL > s.maxTTL {
		return core.IssuedToken{}, ErrAppGrantInvalid
	}
	approved, err := ActiveAppGrant(state, request.GrantID, now)
	if err != nil {
		return core.IssuedToken{}, err
	}
	if approved.ProviderTenantID != request.ProviderTenantID || approved.ProviderAppID != request.ProviderAppID || approved.ConsumerTenantID != request.ConsumerTenantID || approved.ConsumerAppID != request.ConsumerAppID || !contains(approved.Audiences, request.Audience) {
		return core.IssuedToken{}, ErrAppGrantDenied
	}
	if !validGrantProviderApp(state, approved) {
		return core.IssuedToken{}, ErrAppGrantDenied
	}
	permissions := request.Permissions
	if len(permissions) == 0 {
		permissions = append([]string(nil), approved.Permissions...)
	}
	if !subset(permissions, approved.Permissions) || now.Add(request.TTL).After(approved.ExpiresAt) {
		return core.IssuedToken{}, ErrAppGrantDenied
	}
	evidence, err := s.verifier.VerifyAppGrantClient(ctx, request.Credential)
	if err != nil {
		if sdkerr.ClassOf(err) == sdkerr.ClassUnavailable {
			return core.IssuedToken{}, ErrAppGrantClientUnavailable
		}
		return core.IssuedToken{}, fmt.Errorf("%w: app grant client verification failed", core.ErrInvalidClientCredentials)
	}
	if !validAppGrantClientEvidence(evidence, request, now) {
		return core.IssuedToken{}, core.ErrInvalidClientCredentials
	}
	identity := core.TokenIdentity{
		Subject: authn.Principal{Type: authn.PrincipalService, ID: evidence.ClientID, TenantID: approved.ProviderTenantID, Attributes: map[string]any{
			"app_grant_id": approved.ID, "provider_app_id": approved.ProviderAppID, "consumer_tenant_id": approved.ConsumerTenantID, "consumer_app_id": approved.ConsumerAppID,
		}},
		ClientID: evidence.ClientID, AppID: approved.ConsumerAppID, AppGrantID: approved.ID,
		Scopes: append([]string(nil), permissions...), Audience: []string{request.Audience}, ExpiresAt: now.Add(request.TTL),
		AuthenticatedAt: evidence.VerifiedAt.UTC(), AuthenticationMethods: []string{evidence.Method}, AuthenticationAssurance: evidence.Assurance,
	}
	issued, err := s.issuer.IssueToken(ctx, core.TokenIssueRequest{Identity: identity, TTL: request.TTL})
	if err != nil {
		return core.IssuedToken{}, fmt.Errorf("%w: %v", core.ErrTokenIssuance, err)
	}
	return core.FinalizeIssuedToken(identity, issued)
}

func validAppGrantClientEvidence(evidence AppGrantClientEvidence, request AppGrantAccessTokenRequest, now time.Time) bool {
	verifiedAt := evidence.VerifiedAt.UTC()
	return evidence.ClientID != "" && evidence.ClientID == strings.TrimSpace(request.Credential.ClientID) &&
		evidence.ConsumerTenantID == request.ConsumerTenantID && evidence.ConsumerAppID == request.ConsumerAppID &&
		evidence.Method != "" && evidence.Method == strings.TrimSpace(request.Credential.Type) && evidence.VerificationID != "" && evidence.Assurance > 0 && !evidence.VerifiedAt.IsZero() &&
		!verifiedAt.After(now) && now.Sub(verifiedAt) <= maximumClientEvidenceAge
}

// ValidateAppGrantToken allows a host token-status validator to fail closed on
// grant revocation/expiry and on claims that no longer match the grant.
func ValidateAppGrantToken(state State, identity core.TokenIdentity, now time.Time) error {
	if identity.AppGrantID == "" {
		return ErrAppGrantInvalid
	}
	approved, err := ActiveAppGrant(state, identity.AppGrantID, now.UTC())
	if err != nil {
		return err
	}
	if !validGrantProviderApp(state, approved) {
		return ErrAppGrantDenied
	}
	attributes := identity.Subject.Attributes
	if identity.Subject.Type != authn.PrincipalService || identity.Subject.TenantID != approved.ProviderTenantID || identity.Subject.ID == "" || identity.Subject.ID != identity.ClientID ||
		identity.AppID != approved.ConsumerAppID || attributes["app_grant_id"] != approved.ID || attributes["provider_app_id"] != approved.ProviderAppID ||
		attributes["consumer_tenant_id"] != approved.ConsumerTenantID || attributes["consumer_app_id"] != approved.ConsumerAppID ||
		!subset(identity.Scopes, approved.Permissions) || !subset(identity.Audience, approved.Audiences) || identity.ExpiresAt.IsZero() || !now.UTC().Before(identity.ExpiresAt) || identity.ExpiresAt.After(approved.ExpiresAt) {
		return ErrAppGrantDenied
	}
	return nil
}

func validGrantProviderApp(state State, approved grant.AppGrant) bool {
	index := state.appIndex(approved.ProviderAppID)
	if index < 0 {
		return false
	}
	app := state.Apps[index]
	return app.Published && app.ProviderTenantID == approved.ProviderTenantID && subset(approved.Permissions, app.RequestedScopes) && subset(approved.Audiences, app.AllowedAudiences)
}
