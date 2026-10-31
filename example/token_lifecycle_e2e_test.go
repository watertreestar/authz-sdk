package example_test

import (
	resourcecore "authz-sdk/resource"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	core "authz-sdk"
	"authz-sdk/appreg"
	"authz-sdk/authn"
	"authz-sdk/credential"
	"authz-sdk/credential/refresh"
	"authz-sdk/jose"
	"authz-sdk/keyring"
	"authz-sdk/middleware/httpauth"
	"authz-sdk/oauthflow"
)

func TestRefreshRotationAndReuseRevokesFamily(t *testing.T) {
	now := time.Date(2026, 10, 30, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	refreshMachine, err := refresh.NewMachine(refresh.Config{Keys: newRefreshDigestKeys(), MaxFamilyTTL: 24 * time.Hour, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := refreshMachine.Issue(context.Background(), refresh.State{}, refresh.IssueRequest{
		Subject:  credential.SubjectRef{Type: credential.SubjectUser, ID: "user-1", TenantID: "tenant-1"},
		ClientID: "web-client", Audience: []string{"orders-api"}, Scopes: []string{"orders:read"}, TTL: time.Hour,
		AuthenticatedAt: now.Add(-10 * time.Minute), AuthenticationMethods: []string{"password", "totp"}, AuthenticationAssurance: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	oauthState := oauthflow.State{Clients: []oauthflow.ClientDefinition{{
		ID: "web-client", TenantID: "tenant-1", Name: "web-client", Type: oauthflow.ClientConfidential, Status: oauthflow.ClientActive,
		GrantTypes: []oauthflow.GrantType{oauthflow.GrantRefreshToken}, AuthenticationMethods: []oauthflow.ClientAuthenticationMethod{oauthflow.AuthMethodPrivateKeyJWT},
		AllowedScopes: []string{"orders:read"}, AllowedAudiences: []string{"orders-api"},
	}}}
	verifyClient := oauthflow.ClientAuthenticationVerifierFunc(func(_ context.Context, client oauthflow.ClientDefinition, input oauthflow.ClientAuthenticationInput) (oauthflow.ClientAuthenticationEvidence, error) {
		if input.Credential != "signed-client-assertion" {
			return oauthflow.ClientAuthenticationEvidence{}, errors.New("bad assertion")
		}
		return oauthflow.ClientAuthenticationEvidence{ClientID: client.ID, Method: input.Method, VerificationID: "refresh-jti", VerifiedAt: now}, nil
	})
	machine := oauthflow.NewMachine(oauthflow.WithClock(clock))
	request := oauthflow.RefreshExchangeRequest{TenantID: "tenant-1", ClientID: "web-client", Token: issued.Plaintext, Scopes: []string{"orders:read"}, Audiences: []string{"orders-api"}, Actor: "web-client"}
	rotatedState, result, _, err := machine.ExchangeRefreshTokenWithVerifier(context.Background(), oauthState, refreshMachine, issued.State, request,
		oauthflow.ClientAuthenticationInput{Method: oauthflow.AuthMethodPrivateKeyJWT, Credential: "signed-client-assertion"}, verifyClient)
	if err != nil || result.ReplacementToken == "" || result.ReuseDetected || result.Intent.AuthenticationAssurance != 2 {
		t.Fatalf("rotation result=%#v err=%v", result, err)
	}

	reusedState, reused, _, err := machine.ExchangeRefreshTokenWithVerifier(context.Background(), oauthState, refreshMachine, rotatedState, request,
		oauthflow.ClientAuthenticationInput{Method: oauthflow.AuthMethodPrivateKeyJWT, Credential: "signed-client-assertion"}, verifyClient)
	if err != nil || !reused.ReuseDetected || len(reusedState.Families) != 1 || reusedState.Families[0].Status != refresh.FamilyRevoked {
		t.Fatalf("reuse result=%#v state=%#v err=%v", reused, reusedState, err)
	}
	request.Token = result.ReplacementToken
	if _, _, _, err := machine.ExchangeRefreshTokenWithVerifier(context.Background(), oauthState, refreshMachine, reusedState, request,
		oauthflow.ClientAuthenticationInput{Method: oauthflow.AuthMethodPrivateKeyJWT, Credential: "signed-client-assertion"}, verifyClient); !errors.Is(err, refresh.ErrInvalidToken) {
		t.Fatalf("replacement remained valid after family revocation: %v", err)
	}
}

func TestAppGrantJWTRevocationAtProtectedHandler(t *testing.T) {
	now := time.Date(2026, 10, 30, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	state := appreg.State{
		Apps: []appreg.App{{ID: "provider-app", ProviderTenantID: "provider", Published: true, RequestedScopes: []string{"reports:read"}, AllowedAudiences: []string{"reports-api"}}},
		AppGrants: []appreg.AppGrant{{
			ID: "grant-1", ProviderTenantID: "provider", ProviderAppID: "provider-app", ConsumerTenantID: "consumer", ConsumerAppID: "consumer-app",
			Permissions: []string{"reports:read"}, Audiences: []string{"reports-api"}, Status: appreg.AppGrantActive, ExpiresAt: now.Add(time.Hour),
		}},
	}
	keys := newMemoryKeyStore(now)
	issuer, err := jose.NewIssuer(jose.IssuerConfig{Issuer: keys.metadata.Issuer, Algorithm: keyring.AlgorithmEdDSA, Keys: keys, MaxTokenTTL: time.Hour, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	clientVerifier := appreg.AppGrantClientVerifierFunc(func(_ context.Context, credential core.ClientCredential) (appreg.AppGrantClientEvidence, error) {
		if credential.Value != "consumer-proof" {
			return appreg.AppGrantClientEvidence{}, core.ErrInvalidClientCredentials
		}
		return appreg.AppGrantClientEvidence{
			ClientID: credential.ClientID, ConsumerTenantID: "consumer", ConsumerAppID: "consumer-app",
			Method: credential.Type, VerificationID: "consumer-jti", VerifiedAt: now, Assurance: 2,
		}, nil
	})
	service, err := appreg.NewAppGrantTokenService(clientVerifier, issuer, time.Hour, clock)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := service.Exchange(context.Background(), state, appreg.AppGrantAccessTokenRequest{
		GrantID: "grant-1", ProviderTenantID: "provider", ProviderAppID: "provider-app", ConsumerTenantID: "consumer", ConsumerAppID: "consumer-app",
		Credential: core.ClientCredential{ClientID: "consumer-client", Type: "private_key_jwt", Value: "consumer-proof"},
		Audience:   "reports-api", Permissions: []string{"reports:read"}, TTL: 30 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	status, err := appreg.NewAppGrantTokenStatusValidator(appreg.AppGrantStateResolverFunc(func(_ context.Context, grantID string) (appreg.State, error) {
		if grantID != "grant-1" {
			return appreg.State{}, errors.New("unknown grant")
		}
		return state, nil
	}), clock)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := jose.NewVerifier(jose.VerifierConfig{
		Issuer: keys.metadata.Issuer, AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA}, Keys: keys,
		MaxTokenTTL: time.Hour, Clock: clock, StatusValidator: status,
	})
	if err != nil {
		t.Fatal(err)
	}
	adapter, _ := core.NewTokenAuthnAdapter(verifier, core.WithTokenAuthnClock(clock))
	bearer, _ := authn.NewBearerAuthenticator(adapter)
	manager, _ := authn.NewManagerWithOptions(authn.ModeFirst, []authn.Authenticator{bearer}, authn.WithManagerClock(clock))
	pipeline, _ := core.NewAuthorizationPipeline(allowAuthorizer{}, nil, core.WithAuthorizationClock(clock))
	handler := httpauth.Authentication(manager, httpauth.RequestConfig{ExpectedAudience: "reports-api", TenantID: "provider"})(
		httpauth.RequireSecurity(pipeline, "reports:read", func(*http.Request) (resourcecore.Resource, error) {
			return resourcecore.Resource{Kind: "report", ID: "report-1", TenantID: "provider", AppID: "reports-api"}, nil
		}, authn.StepUpRequirement{})(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusNoContent) })))

	call := func() int {
		request := httptest.NewRequest(http.MethodGet, "/reports/report-1", nil)
		request.Header.Set("Authorization", "Bearer "+issued.Value)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response.Code
	}
	if status := call(); status != http.StatusNoContent {
		t.Fatalf("active grant status=%d", status)
	}
	state.AppGrants[0].Status = appreg.AppGrantRevoked
	if status := call(); status != http.StatusUnauthorized {
		t.Fatalf("revoked grant status=%d", status)
	}

	withoutStatus, err := jose.NewVerifier(jose.VerifierConfig{
		Issuer: keys.metadata.Issuer, AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA}, Keys: keys, MaxTokenTTL: time.Hour, Clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := withoutStatus.VerifyToken(context.Background(), issued.Value, "reports-api"); !errors.Is(err, jose.ErrTokenRejected) {
		t.Fatalf("app grant token accepted without dedicated validator: %v", err)
	}
}
