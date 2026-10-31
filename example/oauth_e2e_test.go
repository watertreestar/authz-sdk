package example_test

import (
	resourcecore "authz-sdk/resource"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	core "authz-sdk"
	"authz-sdk/authn"
	"authz-sdk/jose"
	"authz-sdk/keyring"
	"authz-sdk/middleware/httpauth"
	"authz-sdk/oauthflow"
)

func TestOAuthAuthorizationCodeToProtectedHandler(t *testing.T) {
	now := time.Date(2026, 10, 30, 8, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	machine := oauthflow.NewMachine(oauthflow.WithClock(clock))
	state := oauthflow.State{}
	client := oauthflow.ClientDefinition{
		ID: "web-client", TenantID: "tenant-1", Name: "Example web client", Type: oauthflow.ClientConfidential,
		RedirectURIs: []string{"https://client.example/callback"}, GrantTypes: []oauthflow.GrantType{oauthflow.GrantAuthorizationCode},
		AuthenticationMethods: []oauthflow.ClientAuthenticationMethod{oauthflow.AuthMethodPrivateKeyJWT},
		AllowedScopes:         []string{"orders:read"}, AllowedAudiences: []string{"orders-api"}, PKCEPolicy: oauthflow.PKCERequired,
	}
	var err error
	state, _, err = machine.RegisterClient(state, client, "admin")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = machine.ActivateClient(state, client.ID, "admin")
	if err != nil {
		t.Fatal(err)
	}

	verifier := "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"
	challengeHash := sha256.Sum256([]byte(verifier))
	authorization := oauthflow.AuthorizationRequest{
		TenantID: "tenant-1", ClientID: client.ID, RedirectURI: client.RedirectURIs[0], ResponseType: "code",
		Scopes: []string{"orders:read"}, Audiences: []string{"orders-api"}, State: "browser-state", Nonce: "oidc-nonce",
		CodeChallenge: base64.RawURLEncoding.EncodeToString(challengeHash[:]), CodeChallengeMethod: oauthflow.PKCEMethodS256,
	}
	if _, err := machine.ValidateAuthorizationRequest(state, func() oauthflow.AuthorizationRequest {
		bad := authorization
		bad.Scopes = []string{"orders:admin"}
		return bad
	}()); !errors.Is(err, oauthflow.ErrInvalid) {
		t.Fatalf("scope expansion was accepted: %v", err)
	}

	state, _, err = machine.RequestConsent(state, oauthflow.Consent{ID: "consent-1", SubjectID: "user-1", ExpiresAt: now.Add(time.Hour)}, authorization, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = machine.ApproveConsent(state, "consent-1", authorization.Scopes, authorization.Audiences, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	security := authn.SecurityContext{
		Principal: authn.Principal{Type: authn.PrincipalUser, ID: "user-1", TenantID: "tenant-1"},
		Credential: authn.CredentialContext{Evidence: []authn.AuthenticationEvidence{
			{Method: authn.MethodPassword, Assurance: 1, AuthenticatedAt: now.Add(-10 * time.Minute)},
			{Method: authn.MethodTOTP, Assurance: 2, AuthenticatedAt: now.Add(-5 * time.Minute)},
		}},
	}
	evidence, err := oauthflow.SubjectAuthenticationFromSecurityContext(security)
	if err != nil {
		t.Fatal(err)
	}
	code := "authorization-code-with-more-than-32-characters"
	state, _, err = machine.IssueAuthorizationCode(state, code, oauthflow.CodeIssueRequest{
		ID: "code-1", ConsentID: "consent-1", SubjectID: "user-1", Authorization: authorization,
		Authentication: evidence, ExpiresAt: now.Add(5 * time.Minute),
	}, "user-1")
	if err != nil {
		t.Fatal(err)
	}

	clientVerifier := oauthflow.ClientAuthenticationVerifierFunc(func(_ context.Context, definition oauthflow.ClientDefinition, input oauthflow.ClientAuthenticationInput) (oauthflow.ClientAuthenticationEvidence, error) {
		if input.Credential != "signed-client-assertion" {
			return oauthflow.ClientAuthenticationEvidence{}, errors.New("invalid assertion")
		}
		return oauthflow.ClientAuthenticationEvidence{ClientID: definition.ID, Method: input.Method, VerificationID: "assertion-jti", VerifiedAt: now}, nil
	})
	exchange := oauthflow.CodeExchangeRequest{ExpectedStateVersion: state.Version, TenantID: "tenant-1", ClientID: client.ID, RedirectURI: client.RedirectURIs[0], Code: code, CodeVerifier: verifier}
	if _, _, _, err := machine.ExchangeAuthorizationCodeWithVerifier(context.Background(), state, exchange,
		oauthflow.ClientAuthenticationInput{Method: oauthflow.AuthMethodPrivateKeyJWT, Credential: "bad"}, clientVerifier, client.ID); !errors.Is(err, oauthflow.ErrClientInvalid) {
		t.Fatalf("bad client proof was accepted: %v", err)
	}
	badPKCE := exchange
	badPKCE.CodeVerifier = verifier + "x"
	if _, _, _, err := machine.ExchangeAuthorizationCodeWithVerifier(context.Background(), state, badPKCE,
		oauthflow.ClientAuthenticationInput{Method: oauthflow.AuthMethodPrivateKeyJWT, Credential: "signed-client-assertion"}, clientVerifier, client.ID); !errors.Is(err, oauthflow.ErrInvalid) {
		t.Fatalf("bad PKCE verifier was accepted: %v", err)
	}

	consumedState, intent, _, err := machine.ExchangeAuthorizationCodeWithVerifier(context.Background(), state, exchange,
		oauthflow.ClientAuthenticationInput{Method: oauthflow.AuthMethodPrivateKeyJWT, Credential: "signed-client-assertion"}, clientVerifier, client.ID)
	if err != nil {
		t.Fatal(err)
	}
	replay := exchange
	replay.ExpectedStateVersion = consumedState.Version
	if _, _, _, err := machine.ExchangeAuthorizationCodeWithVerifier(context.Background(), consumedState, replay,
		oauthflow.ClientAuthenticationInput{Method: oauthflow.AuthMethodPrivateKeyJWT, Credential: "signed-client-assertion"}, clientVerifier, client.ID); !errors.Is(err, oauthflow.ErrCodeReplay) {
		t.Fatalf("authorization code replay was accepted: %v", err)
	}
	if !intent.AuthenticatedAt.Equal(now.Add(-10*time.Minute)) || intent.AuthenticationAssurance != 2 || len(intent.AuthenticationMethods) != 2 {
		t.Fatalf("authentication evidence was not preserved: %#v", intent)
	}

	identity, err := oauthflow.AccessTokenIdentity(intent, "web-app", now.Add(30*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	keys := newMemoryKeyStore(now)
	issuer, err := jose.NewIssuer(jose.IssuerConfig{Issuer: keys.metadata.Issuer, Algorithm: keyring.AlgorithmEdDSA, Keys: keys, MaxTokenTTL: time.Hour, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := issuer.IssueToken(context.Background(), core.TokenIssueRequest{Identity: identity, TTL: 30 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	jwtVerifier, err := jose.NewVerifier(jose.VerifierConfig{Issuer: keys.metadata.Issuer, AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA}, Keys: keys, MaxTokenTTL: time.Hour, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	adapter, _ := core.NewTokenAuthnAdapter(jwtVerifier, core.WithTokenAuthnClock(clock))
	bearer, _ := authn.NewBearerAuthenticator(adapter)
	manager, _ := authn.NewManagerWithOptions(authn.ModeFirst, []authn.Authenticator{bearer}, authn.WithManagerClock(clock))
	pipeline, _ := core.NewAuthorizationPipeline(allowAuthorizer{}, nil, core.WithAuthorizationClock(clock))

	reached := false
	handler := httpauth.Authentication(manager, httpauth.RequestConfig{ExpectedAudience: "orders-api", TenantID: "tenant-1"})(
		httpauth.RequireSecurity(pipeline, "orders:read", func(*http.Request) (resourcecore.Resource, error) {
			return resourcecore.Resource{Kind: "order", ID: "order-1", TenantID: "tenant-1", AppID: "orders-api"}, nil
		}, authn.StepUpRequirement{})(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			reached = true
			ctx, ok := httpauth.SecurityContextFromContext(request.Context())
			if !ok || ctx.Principal.ID != "user-1" || ctx.EffectiveAssurance() != 2 || len(ctx.Credential.Evidence) != 3 {
				t.Fatalf("unexpected security context: %#v", ctx)
			}
			writer.WriteHeader(http.StatusNoContent)
		})))
	request := httptest.NewRequest(http.MethodGet, "/orders/order-1", nil)
	request.Header.Set("Authorization", "Bearer "+issued.Value)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || !reached {
		t.Fatalf("protected handler status=%d reached=%v body=%q", response.Code, reached, response.Body.String())
	}

	wrongAudience := httpauth.Authentication(manager, httpauth.RequestConfig{ExpectedAudience: "admin-api", TenantID: "tenant-1"})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("wrong-audience token reached handler")
	}))
	request = httptest.NewRequest(http.MethodGet, "/admin", nil)
	request.Header.Set("Authorization", "Bearer "+issued.Value)
	response = httptest.NewRecorder()
	wrongAudience.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("wrong audience status=%d", response.Code)
	}
}
