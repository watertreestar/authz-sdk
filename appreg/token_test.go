package appreg

import (
	"context"
	"errors"
	authn "github.com/watertreestar/authz-sdk/authn"
	"testing"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/jose"
)

type appGrantIssuerStub struct {
	mutate func(core.TokenIdentity) core.TokenIdentity
}

func (s appGrantIssuerStub) IssueToken(_ context.Context, request core.TokenIssueRequest) (core.IssuedToken, error) {
	identity := request.Identity
	if s.mutate != nil {
		identity = s.mutate(identity)
	}
	identity.Issuer = "issuer"
	identity.TokenID = "token-1"
	identity.IssuedAt = identity.AuthenticatedAt
	return core.IssuedToken{Value: "signed-token", Identity: identity}, nil
}

func TestAppGrantTokenServiceBindsGrantClientAndTTL(t *testing.T) {
	now := time.Date(2026, 10, 29, 15, 0, 0, 0, time.UTC)
	verifier := AppGrantClientVerifierFunc(func(_ context.Context, credential core.ClientCredential) (AppGrantClientEvidence, error) {
		if credential.Value != "proof" {
			t.Fatal("credential proof not forwarded")
		}
		return AppGrantClientEvidence{ClientID: "client-1", ConsumerTenantID: "consumer", ConsumerAppID: "consumer-app", Method: "private_key_jwt", VerificationID: "jti-1", VerifiedAt: now, Assurance: 2}, nil
	})
	service, err := NewAppGrantTokenService(verifier, appGrantIssuerStub{}, time.Hour, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	state := activeGrantState(now.Add(30 * time.Minute))
	request := validAppGrantTokenRequest()
	request.TTL = 20 * time.Minute
	issued, err := service.Exchange(context.Background(), state, request)
	if err != nil {
		t.Fatal(err)
	}
	identity := issued.Identity
	if issued.Value == "" || identity.AppGrantID != "grant-1" || identity.Subject.TenantID != "provider" || identity.ClientID != "client-1" || identity.AppID != "consumer-app" ||
		identity.Subject.Attributes["consumer_tenant_id"] != "consumer" || len(identity.Scopes) != 1 || identity.Scopes[0] != "report:read" || !identity.ExpiresAt.Equal(now.Add(20*time.Minute)) {
		t.Fatalf("issued=%#v", issued)
	}
	if err := ValidateAppGrantToken(state, identity, now); err != nil {
		t.Fatalf("validate token: %v", err)
	}
}

func TestAppGrantTokenServiceFailsClosed(t *testing.T) {
	now := time.Date(2026, 10, 29, 15, 0, 0, 0, time.UTC)
	evidence := AppGrantClientEvidence{ClientID: "client-1", ConsumerTenantID: "consumer", ConsumerAppID: "consumer-app", Method: "private_key_jwt", VerificationID: "verification-1", VerifiedAt: now, Assurance: 2}
	verifier := AppGrantClientVerifierFunc(func(context.Context, core.ClientCredential) (AppGrantClientEvidence, error) { return evidence, nil })
	service, _ := NewAppGrantTokenService(verifier, appGrantIssuerStub{}, time.Hour, func() time.Time { return now })
	active := activeGrantState(now.Add(30 * time.Minute))
	tests := []struct {
		name    string
		state   State
		request AppGrantAccessTokenRequest
		want    error
	}{
		{name: "cross consumer", state: active, request: func() AppGrantAccessTokenRequest {
			value := validAppGrantTokenRequest()
			value.ConsumerTenantID = "other"
			return value
		}(), want: ErrAppGrantDenied},
		{name: "permission expansion", state: active, request: func() AppGrantAccessTokenRequest {
			value := validAppGrantTokenRequest()
			value.Permissions = []string{"admin"}
			return value
		}(), want: ErrAppGrantDenied},
		{name: "audience expansion", state: active, request: func() AppGrantAccessTokenRequest {
			value := validAppGrantTokenRequest()
			value.Audience = "admin-api"
			return value
		}(), want: ErrAppGrantDenied},
		{name: "ttl exceeds grant", state: active, request: func() AppGrantAccessTokenRequest {
			value := validAppGrantTokenRequest()
			value.TTL = 31 * time.Minute
			return value
		}(), want: ErrAppGrantDenied},
		{name: "revoked", state: func() State {
			value := activeGrantState(now.Add(time.Hour))
			value.AppGrants[0].Status = AppGrantRevoked
			return value
		}(), request: validAppGrantTokenRequest(), want: ErrAppGrantDenied},
		{name: "expired", state: activeGrantState(now), request: validAppGrantTokenRequest(), want: ErrAppGrantDenied},
		{name: "provider unpublished", state: func() State {
			value := activeGrantState(now.Add(time.Hour))
			value.Apps[0].Published = false
			return value
		}(), request: validAppGrantTokenRequest(), want: ErrAppGrantDenied},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := service.Exchange(context.Background(), test.state, test.request); !errors.Is(err, test.want) {
				t.Fatalf("err=%v want=%v", err, test.want)
			}
		})
	}

	t.Run("client mismatch", func(t *testing.T) {
		badEvidence := evidence
		badEvidence.ClientID = "other-client"
		badVerifier := AppGrantClientVerifierFunc(func(context.Context, core.ClientCredential) (AppGrantClientEvidence, error) { return badEvidence, nil })
		badService, _ := NewAppGrantTokenService(badVerifier, appGrantIssuerStub{}, time.Hour, func() time.Time { return now })
		if _, err := badService.Exchange(context.Background(), active, validAppGrantTokenRequest()); !errors.Is(err, ErrAppGrantDenied) && !errors.Is(err, core.ErrInvalidClientCredentials) {
			t.Fatalf("client mismatch err=%v", err)
		}
	})

	t.Run("issuer boundary rewrite", func(t *testing.T) {
		issuer := appGrantIssuerStub{mutate: func(identity core.TokenIdentity) core.TokenIdentity { identity.AppGrantID = "other"; return identity }}
		badService, _ := NewAppGrantTokenService(verifier, issuer, time.Hour, func() time.Time { return now })
		if _, err := badService.Exchange(context.Background(), active, validAppGrantTokenRequest()); !errors.Is(err, core.ErrTokenIssuance) {
			t.Fatalf("issuer rewrite err=%v", err)
		}
	})
}

func TestValidateAppGrantTokenRejectsRevocationAndClaimExpansion(t *testing.T) {
	now := time.Date(2026, 10, 29, 15, 0, 0, 0, time.UTC)
	state := activeGrantState(now.Add(time.Hour))
	identity := core.TokenIdentity{AuthenticatedAt: time.Unix(1700000000, 0), AuthenticationMethods: []string{"password"}, AuthenticationAssurance: 1,
		Subject:  authn.Principal{Type: authn.PrincipalService, ID: "client-1", TenantID: "provider", Attributes: map[string]any{"app_grant_id": "grant-1", "provider_app_id": "provider-app", "consumer_tenant_id": "consumer", "consumer_app_id": "consumer-app"}},
		ClientID: "client-1", AppID: "consumer-app", AppGrantID: "grant-1", Scopes: []string{"report:read"}, Audience: []string{"report-api"}, ExpiresAt: now.Add(30 * time.Minute),
	}
	expanded := identity
	expanded.Scopes = []string{"admin"}
	if err := ValidateAppGrantToken(state, expanded, now); !errors.Is(err, ErrAppGrantDenied) {
		t.Fatalf("expanded err=%v", err)
	}
	state.AppGrants[0].Status = AppGrantRevoked
	if err := ValidateAppGrantToken(state, identity, now); !errors.Is(err, ErrAppGrantDenied) {
		t.Fatalf("revoked err=%v", err)
	}
}

func TestAppGrantTokenStatusValidatorLoadsCurrentState(t *testing.T) {
	now := time.Date(2026, 10, 30, 8, 0, 0, 0, time.UTC)
	state := activeGrantState(now.Add(time.Hour))
	resolver := AppGrantStateResolverFunc(func(_ context.Context, grantID string) (State, error) {
		if grantID != "grant-1" {
			return State{}, errors.New("unexpected grant")
		}
		return state, nil
	})
	validator, err := NewAppGrantTokenStatusValidator(resolver, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	claims := jose.Claims{
		Subject: authn.Principal{Type: authn.PrincipalService, ID: "client-1", TenantID: "provider", Attributes: map[string]any{
			"app_grant_id": "grant-1", "provider_app_id": "provider-app", "consumer_tenant_id": "consumer", "consumer_app_id": "consumer-app",
		}},
		ClientID: "client-1", AppID: "consumer-app", AppGrantID: "grant-1", Scopes: []string{"report:read"}, Audience: []string{"report-api"}, ExpiresAt: now.Add(30 * time.Minute),
	}
	if err := validator.ValidateToken(context.Background(), claims); err != nil {
		t.Fatalf("active grant err=%v", err)
	}
	state.AppGrants[0].Status = AppGrantRevoked
	if err := validator.ValidateToken(context.Background(), claims); !errors.Is(err, ErrAppGrantDenied) {
		t.Fatalf("revoked grant err=%v", err)
	}
	if err := validator.ValidateToken(context.Background(), jose.Claims{TokenID: "normal-token"}); err != nil {
		t.Fatalf("normal token err=%v", err)
	}

	unavailable, _ := NewAppGrantTokenStatusValidator(AppGrantStateResolverFunc(func(context.Context, string) (State, error) {
		return State{}, errors.New("store down")
	}), func() time.Time { return now })
	if err := unavailable.ValidateToken(context.Background(), claims); !errors.Is(err, ErrAppGrantStatusUnavailable) {
		t.Fatalf("unavailable err=%v", err)
	}
}

func activeGrantState(expiresAt time.Time) State {
	return State{Apps: []App{{ID: "provider-app", ProviderTenantID: "provider", Published: true, RequestedScopes: []string{"report:read"}, AllowedAudiences: []string{"report-api"}}}, AppGrants: []AppGrant{{
		ID: "grant-1", ProviderTenantID: "provider", ProviderAppID: "provider-app", ConsumerTenantID: "consumer", ConsumerAppID: "consumer-app",
		Permissions: []string{"report:read"}, Audiences: []string{"report-api"}, Status: AppGrantActive, ExpiresAt: expiresAt,
	}}}
}

func validAppGrantTokenRequest() AppGrantAccessTokenRequest {
	return AppGrantAccessTokenRequest{
		GrantID: "grant-1", ProviderTenantID: "provider", ProviderAppID: "provider-app", ConsumerTenantID: "consumer", ConsumerAppID: "consumer-app",
		Credential: core.ClientCredential{ClientID: "client-1", Type: "private_key_jwt", Value: "proof"}, Audience: "report-api", Permissions: []string{"report:read"}, TTL: 20 * time.Minute,
	}
}
