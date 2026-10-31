package example_test

import (
	resourcecore "authz-sdk/resource"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	core "authz-sdk"
	"authz-sdk/authn"
	"authz-sdk/authn/lifetime"
	"authz-sdk/credential"
	"authz-sdk/credential/apikey"

	passwordcrypto "authz-sdk/credential/password"
	"authz-sdk/identity"
	"authz-sdk/jose"
	"authz-sdk/keyring"
	"authz-sdk/middleware/httpauth"
)

func TestLocalAccountPasswordCredentialLifecycle(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }
	identityMachine := identity.NewMachine(identity.WithClock(clock))
	identityState, identityEvents, err := identityMachine.CreateAccount(identity.State{}, identity.Account{
		ID: "alice", TenantID: "tenant-1", Attributes: map[string]string{"department": "finance"},
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}

	peppers := &memoryPepperStore{active: "pepper-v1", values: map[string][]byte{
		"pepper-v1": []byte("example password pepper v1 with 32 bytes"),
		"pepper-v2": []byte("example password pepper v2 with 32 bytes"),
	}}
	oldParams := passwordcrypto.Params{Memory: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}
	newParams := oldParams
	newParams.Iterations = 2
	oldHasher, err := passwordcrypto.NewHasher(oldParams, peppers)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := oldHasher.Hash(context.Background(), []byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	credentialMachine := credential.NewMachine(credential.WithClock(clock))
	credentialState, credentialEvents, err := credentialMachine.Register(credential.State{}, credential.Record{
		ID: "password-1", Kind: credential.KindPassword,
		Subject:  credential.SubjectRef{Type: credential.SubjectUser, ID: "alice", TenantID: "tenant-1"},
		Verifier: verifier, ScopeUnrestricted: false, Scopes: []string{"profile:read"}, AudienceUnrestricted: false, Audience: []string{"account-api"},
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	identityState, bindEvents, err := identityMachine.Bind(identityState, identity.IdentityBinding{
		ID: "binding-1", TenantID: "tenant-1", AppID: "web-app", AccountID: "alice",
		Provider: "local", Identifier: " Alice@Example.COM ", CredentialID: "password-1",
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}

	newHasher, err := passwordcrypto.NewHasher(newParams, peppers)
	if err != nil {
		t.Fatal(err)
	}
	resolver := identity.SnapshotPasswordResolver{Identities: identityState, Credentials: credentialState}
	passwordAuth, err := authn.NewPasswordAuthenticator(resolver, newHasher, authn.WithPasswordClock(clock))
	if err != nil {
		t.Fatal(err)
	}
	manager, err := authn.NewManagerWithOptions(authn.ModeFirst, []authn.Authenticator{passwordAuth}, authn.WithManagerClock(clock))
	if err != nil {
		t.Fatal(err)
	}
	request := authn.AuthRequest{
		TenantID: "tenant-1", AppID: "web-app", ExpectedAudience: "account-api",
		Credentials: []authn.Credential{{Kind: authn.CredentialPassword, Value: "correct horse battery staple", Attributes: map[string]string{"provider": "local", "identifier": "alice@example.com", "app_id": "web-app"}}},
	}
	result := manager.Authenticate(context.Background(), request)
	if result.Status != authn.AuthAuthenticated || result.SecurityContext.Principal.ID != "alice" || len(result.SecurityContext.CredentialEffects) != 1 || result.SecurityContext.CredentialEffects[0].Type != authn.CredentialEffectRehashRequired {
		t.Fatalf("password authentication result=%#v err=%v", result, result.Err)
	}
	if result.SecurityContext.Credential.Scopes[0] != "profile:read" || result.SecurityContext.Credential.Audience[0] != "account-api" {
		t.Fatalf("credential boundaries lost: %#v", result.SecurityContext.Credential)
	}
	bad := request
	bad.Credentials = []authn.Credential{{Kind: authn.CredentialPassword, Value: "wrong", Attributes: request.Credentials[0].Attributes}}
	if rejected := manager.Authenticate(context.Background(), bad); rejected.Status != authn.AuthRejected || !errors.Is(rejected.Err, authn.ErrInvalidCredentials) {
		t.Fatalf("wrong password result=%#v", rejected)
	}

	identityState, _, effects, err := identityMachine.SetBindingStatusWithEffects(identityState, "binding-1", identity.BindingSuspended, "admin")
	if err != nil || len(effects) != 2 {
		t.Fatalf("suspend binding effects=%#v err=%v", effects, err)
	}
	disabledResolver := identity.SnapshotPasswordResolver{Identities: identityState, Credentials: credentialState}
	disabledAuth, _ := authn.NewPasswordAuthenticator(disabledResolver, newHasher, authn.WithPasswordClock(clock))
	disabledManager, _ := authn.NewManager(authn.ModeFirst, disabledAuth)
	if rejected := disabledManager.Authenticate(context.Background(), request); rejected.Status != authn.AuthRejected {
		t.Fatalf("suspended identity authenticated: %#v", rejected)
	}

	encoded, _ := json.Marshal(struct {
		Identity   any
		Binding    any
		Credential any
	}{identityEvents, bindEvents, credentialEvents})
	if strings.Contains(string(encoded), verifier.Value) || strings.Contains(string(encoded), "correct horse") {
		t.Fatalf("secret leaked into audit events: %s", encoded)
	}
}

func TestAPIKeyAndClientCredentialsReachProtectedHandlers(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	keys := newRefreshDigestKeys()
	credentialMachine := credential.NewMachine(credential.WithClock(func() time.Time { return now }))
	resolver := &memoryCredentialResolver{}

	apiGenerator, _ := apikey.NewAPIKeyGenerator(keys)
	apiIssued, err := apiGenerator.Generate(context.Background(), "api-key-1", credential.SubjectRef{Type: credential.SubjectService, ID: "worker-1", TenantID: "tenant-1"}, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	apiIssued.Record.ScopeUnrestricted = true
	apiIssued.Record.Scopes = []string{"jobs:run"}
	apiIssued.Record.AudienceUnrestricted = true
	apiIssued.Record.Audience = []string{"jobs-api"}
	resolver.state, _, err = credentialMachine.Register(resolver.state, apiIssued.Record, "admin")
	if err != nil {
		t.Fatal(err)
	}
	apiVerifier, _ := apikey.NewAPIKeyVerifier(resolver, keys, 1)
	apiAuthenticator, _ := authn.NewAPIKeyAuthenticator(apiVerifier, authn.WithAPIKeyClock(func() time.Time { return now }))
	apiManager, _ := authn.NewManagerWithOptions(authn.ModeFirst, []authn.Authenticator{apiAuthenticator}, authn.WithManagerClock(func() time.Time { return now }))
	pipeline, _ := core.NewAuthorizationPipeline(allowAuthorizer{}, nil, core.WithAuthorizationClock(func() time.Time { return now }))
	apiHandler := httpauth.Authentication(apiManager, httpauth.RequestConfig{APIKeyHeaderName: "X-API-Key", TenantID: "tenant-1", ExpectedAudience: "jobs-api"})(
		httpauth.RequireSecurity(pipeline, "jobs:run", func(*http.Request) (resourcecore.Resource, error) {
			return resourcecore.Resource{Kind: "job", ID: "job-1", TenantID: "tenant-1", AppID: "jobs-api"}, nil
		}, authn.StepUpRequirement{})(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusNoContent) })))
	callAPI := func(value string) int {
		request := httptest.NewRequest(http.MethodPost, "/jobs/1/run", nil)
		request.Header.Set("X-API-Key", value)
		response := httptest.NewRecorder()
		apiHandler.ServeHTTP(response, request)
		return response.Code
	}
	if status := callAPI(apiIssued.Plaintext); status != http.StatusNoContent {
		t.Fatalf("valid api key status=%d", status)
	}
	if status := callAPI(apiIssued.Plaintext + "x"); status != http.StatusUnauthorized {
		t.Fatalf("invalid api key status=%d", status)
	}
	resolver.state, _, err = credentialMachine.Revoke(resolver.state, "api-key-1", "admin")
	if err != nil || callAPI(apiIssued.Plaintext) != http.StatusUnauthorized {
		t.Fatalf("revoked api key accepted: %v", err)
	}

	clientSecretGenerator, _ := apikey.NewClientSecretGenerator(keys)
	secret, err := clientSecretGenerator.Generate(context.Background(), "client-secret-1", credential.SubjectRef{Type: credential.SubjectService, ID: "billing-client", TenantID: "tenant-1"}, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	resolver.state, _, err = credentialMachine.Register(resolver.state, secret.Record, "admin")
	if err != nil {
		t.Fatal(err)
	}
	client := core.Client{ID: "billing-client", Name: "Billing", TenantID: "tenant-1", Enabled: true, GrantedScopes: []string{"invoices:read"}, AllowedAudiences: []string{"billing-api"}}
	clientVerifier, _ := apikey.NewClientCredentialVerifier(resolver, memoryClientResolver{clients: map[string]core.Client{client.ID: client}}, keys)
	registry := core.NewRegistry()
	_ = registry.RegisterCapability(core.Capability{Code: "billing", Name: "Billing"})
	_ = registry.RegisterPermission(core.Permission{Code: "invoices:read", Name: "Read invoices", Capability: "billing"})
	ttl := 15 * time.Minute
	signingKeys := newMemoryKeyStore(now)
	issuer, _ := jose.NewIssuer(jose.IssuerConfig{Issuer: signingKeys.metadata.Issuer, Algorithm: keyring.AlgorithmEdDSA, Keys: signingKeys, MaxTokenTTL: time.Hour, Clock: func() time.Time { return now }})
	service, err := core.NewClientCredentialsService(registry, clientVerifier, issuer, lifetime.Policy{AccessTokenTTL: &ttl})
	if err != nil {
		t.Fatal(err)
	}
	issuedToken, err := service.Exchange(context.Background(), core.AccessTokenRequest{
		Credential: core.ClientCredential{ClientID: client.ID, Type: string(credential.KindClientSecret), Value: secret.Plaintext},
		Audience:   "billing-api", Scopes: []string{"invoices:read"},
	})
	if err != nil {
		t.Fatal(err)
	}
	jwtVerifier, _ := jose.NewVerifier(jose.VerifierConfig{Issuer: signingKeys.metadata.Issuer, AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA}, Keys: signingKeys, MaxTokenTTL: time.Hour, Clock: func() time.Time { return now }})
	identity, err := jwtVerifier.VerifyToken(context.Background(), issuedToken.Value, "billing-api")
	if err != nil || identity.Subject.Type != authn.PrincipalService || identity.Scopes[0] != "invoices:read" {
		t.Fatalf("client token identity=%#v err=%v", identity, err)
	}
	if _, err := service.Exchange(context.Background(), core.AccessTokenRequest{
		Credential: core.ClientCredential{ClientID: client.ID, Type: string(credential.KindClientSecret), Value: secret.Plaintext},
		Audience:   "admin-api", Scopes: []string{"invoices:read"},
	}); !errors.Is(err, core.ErrAudienceNotAllowed) {
		t.Fatalf("audience expansion err=%v", err)
	}
}
