package example_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	core "authz-sdk"
	"authz-sdk/clientassertion"
	"authz-sdk/federation"
	"authz-sdk/keyring"
	"authz-sdk/logout"
)

func TestFederationTrustProvisioningInvitationAndDisableJourney(t *testing.T) {
	now := time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC)
	machine := federation.NewMachine(federation.WithClock(func() time.Time { return now }))
	provider := federation.Provider{
		ID: "workforce", TenantID: "acme", AppID: "console", Kind: federation.ProviderOIDC,
		Issuer: "https://idp.example", ProvisioningMode: federation.ProvisioningJIT, LinkPolicy: federation.LinkVerifiedEmail,
		ClaimMapping: federation.ClaimMapping{Subject: "sub", Email: "email", DisplayName: "name", Attributes: map[string]string{"external_group": "groups"}},
		OIDC:         &federation.OIDCTrust{ClientID: "console", ExpectedAudiences: []string{"console"}, RedirectURI: "https://console.example/callback", AllowedAlgorithms: []string{"RS256"}},
	}
	state, events, err := machine.RegisterProvider(federation.State{}, provider, "admin")
	mustNoError(t, err)
	if len(events) != 1 || !state.Providers[0].Enabled {
		t.Fatalf("provider registration state=%#v events=%#v", state, events)
	}
	assertion := federation.ValidatedAssertion{
		ProviderID: "workforce", Issuer: provider.Issuer, Audiences: []string{"console"}, Algorithm: "RS256",
		Nonce: "nonce-1", ReplayID: "jti-1", VerificationID: "verification-1",
		SignatureVerified: true, ReplayVerified: true, EmailVerified: true, AuthenticatedAt: now,
		Claims: map[string][]string{"sub": {"External-User"}, "email": {"user@example.com"}, "name": {"Alice"}, "groups": {"ops", "security"}},
	}
	mapped, err := federation.MapClaims(state.Providers[0], assertion)
	mustNoError(t, err)
	if mapped.Subject != "External-User" || len(mapped.AttributeValues["external_group"]) != 2 {
		t.Fatalf("mapped identity=%#v", mapped)
	}
	state, request, effects, _, err := machine.BeginProvisioning(state, federation.BeginInput{
		RequestID: "provision-1", IdentityID: "federated-1", BindingID: "binding-1", ProviderID: "workforce",
		Assertion: assertion, ExpiresAt: now.Add(time.Hour),
	}, "system")
	mustNoError(t, err)
	if request.Status != federation.RequestApproved || len(effects) != 2 {
		t.Fatalf("JIT request=%#v effects=%#v", request, effects)
	}
	state, _, err = machine.CompleteProvisioning(state, request.ID, "account-1", "system")
	mustNoError(t, err)
	if len(state.Identities) != 1 || state.Identities[0].Subject != "External-User" {
		t.Fatalf("provisioned state=%#v", state)
	}
	_, existing, effects, repeatedEvents, err := machine.BeginProvisioning(state, federation.BeginInput{
		RequestID: "duplicate", IdentityID: "duplicate", BindingID: "duplicate", ProviderID: "workforce",
		Assertion: assertion, ExpiresAt: now.Add(time.Hour),
	}, "system")
	mustNoError(t, err)
	if existing.AccountID != "account-1" || len(effects) != 0 || len(repeatedEvents) != 0 {
		t.Fatalf("issuer+subject uniqueness failed: existing=%#v effects=%#v events=%#v", existing, effects, repeatedEvents)
	}

	untrusted := assertion
	untrusted.SignatureVerified = false
	if _, err := federation.MapClaims(state.Providers[0], untrusted); !errors.Is(err, federation.ErrDenied) {
		t.Fatalf("unverified assertion accepted: %v", err)
	}
	untrusted = assertion
	untrusted.Audiences = []string{"other-client"}
	if _, err := federation.MapClaims(state.Providers[0], untrusted); !errors.Is(err, federation.ErrDenied) {
		t.Fatalf("wrong audience accepted: %v", err)
	}
	state, disableEffects, _, err := machine.SetIdentityStatus(state, "federated-1", federation.IdentityDisabled, "admin")
	mustNoError(t, err)
	if len(disableEffects) != 1 || disableEffects[0].Type != federation.EffectRevokeSessions {
		t.Fatalf("identity disable effects=%#v", disableEffects)
	}
	if _, _, _, _, err := machine.BeginProvisioning(state, federation.BeginInput{
		RequestID: "disabled", IdentityID: "disabled", BindingID: "disabled", ProviderID: "workforce",
		Assertion: assertion, ExpiresAt: now.Add(time.Hour),
	}, "system"); !errors.Is(err, federation.ErrDenied) {
		t.Fatalf("disabled federated identity authenticated: %v", err)
	}

	inviteProvider := provider
	inviteProvider.ID = "partner"
	inviteProvider.Issuer = "https://partner-idp.example"
	inviteProvider.ProvisioningMode = federation.ProvisioningInvite
	state, _, err = machine.RegisterProvider(state, inviteProvider, "admin")
	mustNoError(t, err)
	state, _, err = machine.CreateInvitation(state, federation.Invitation{
		ID: "invite-1", TenantID: "acme", AppID: "console", ProviderID: "partner",
		Issuer: inviteProvider.Issuer, Subject: "partner-user", ExpiresAt: now.Add(time.Hour),
	}, "admin")
	mustNoError(t, err)
	partnerAssertion := assertion
	partnerAssertion.ProviderID = "partner"
	partnerAssertion.Issuer = inviteProvider.Issuer
	partnerAssertion.ReplayID = "partner-jti"
	partnerAssertion.Claims = map[string][]string{"sub": {"partner-user"}, "email": {"partner@example.com"}}
	state, inviteRequest, _, _, err := machine.BeginProvisioning(state, federation.BeginInput{
		RequestID: "invite-provision", IdentityID: "partner-identity", BindingID: "partner-binding", ProviderID: "partner", InviteID: "invite-1",
		Assertion: partnerAssertion, ExpiresAt: now.Add(time.Hour),
	}, "system")
	mustNoError(t, err)
	if inviteRequest.Status != federation.RequestApproved || state.Invitations[0].Status != federation.InviteConsumed {
		t.Fatalf("invitation was not consumed: request=%#v invitations=%#v", inviteRequest, state.Invitations)
	}
	if _, _, _, _, err := machine.BeginProvisioning(state, federation.BeginInput{
		RequestID: "invite-reuse", IdentityID: "partner-identity-2", BindingID: "partner-binding-2", ProviderID: "partner", InviteID: "invite-1",
		Assertion: partnerAssertion, ExpiresAt: now.Add(time.Hour),
	}, "system"); !errors.Is(err, federation.ErrDenied) {
		t.Fatalf("consumed invitation was reusable: %v", err)
	}
}

type exampleClientAssertionKeys struct{ keys map[string]crypto.PublicKey }

func (r exampleClientAssertionKeys) ResolveClientKey(_ context.Context, _ string, keyID string, _ keyring.Algorithm) (crypto.PublicKey, error) {
	key, ok := r.keys[keyID]
	if !ok {
		return nil, errors.New("client key not found")
	}
	return key, nil
}

// In-memory host adapter. Production hosts need an atomic shared store (for
// example SET NX with expiry), not a process-local map in a multi-node service.
type exampleReplayCache struct {
	mu   sync.Mutex
	used map[string]time.Time
	now  func() time.Time
}

func (c *exampleReplayCache) ValidateAssertionID(_ context.Context, clientID, tokenID string, retainUntil time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := clientID + ":" + tokenID
	if deadline, exists := c.used[key]; exists && c.now().Before(deadline) {
		return errors.New("assertion already used")
	}
	c.used[key] = retainUntil
	return nil
}

func TestPrivateKeyJWTAlgorithmsReplayAndLogoutScopes(t *testing.T) {
	now := time.Date(2026, 10, 31, 13, 0, 0, 0, time.UTC)
	edPublic, edPrivate, err := ed25519.GenerateKey(rand.Reader)
	mustNoError(t, err)
	rsaPrivate, err := rsa.GenerateKey(rand.Reader, 2048)
	mustNoError(t, err)
	keys := exampleClientAssertionKeys{keys: map[string]crypto.PublicKey{"ed-key": edPublic, "rsa-key": &rsaPrivate.PublicKey}}
	clients := memoryClientResolver{clients: map[string]core.Client{
		"ed-client":  {ID: "ed-client", TenantID: "acme", Enabled: true},
		"rsa-client": {ID: "rsa-client", TenantID: "acme", Enabled: true},
	}}
	replay := &exampleReplayCache{used: map[string]time.Time{}, now: func() time.Time { return now }}
	verifier, err := clientassertion.NewVerifier(clientassertion.Config{
		Audience: "https://auth.example/token", AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA, keyring.AlgorithmRS256},
		Keys: keys, Clients: clients, Replay: replay, MaxTTL: time.Minute, Clock: func() time.Time { return now },
	})
	mustNoError(t, err)
	for _, test := range []struct {
		clientID  string
		keyID     string
		algorithm keyring.Algorithm
		signer    crypto.Signer
	}{
		{clientID: "ed-client", keyID: "ed-key", algorithm: keyring.AlgorithmEdDSA, signer: edPrivate},
		{clientID: "rsa-client", keyID: "rsa-key", algorithm: keyring.AlgorithmRS256, signer: rsaPrivate},
	} {
		t.Run(string(test.algorithm), func(t *testing.T) {
			assertion := signClientAssertion(t, test.signer, test.algorithm, test.keyID, test.clientID, "https://auth.example/token", test.clientID+"-jti", now)
			client, err := verifier.VerifyClientCredential(context.Background(), core.ClientCredential{ClientID: test.clientID, Type: clientassertion.CredentialType, Value: assertion})
			mustNoError(t, err)
			if client.ID != test.clientID {
				t.Fatalf("verified client=%#v", client)
			}
			if _, err := verifier.VerifyClientCredential(context.Background(), core.ClientCredential{ClientID: test.clientID, Type: clientassertion.CredentialType, Value: assertion}); !errors.Is(err, clientassertion.ErrReplay) {
				t.Fatalf("assertion replay accepted: %v", err)
			}
		})
	}
	wrongAudience := signClientAssertion(t, edPrivate, keyring.AlgorithmEdDSA, "ed-key", "ed-client", "https://other.example/token", "wrong-aud", now)
	if _, err := verifier.VerifyClientCredential(context.Background(), core.ClientCredential{ClientID: "ed-client", Type: clientassertion.CredentialType, Value: wrongAudience}); !errors.Is(err, clientassertion.ErrInvalid) {
		t.Fatalf("wrong assertion audience accepted: %v", err)
	}

	planner := logout.NewPlanner(logout.WithClock(func() time.Time { return now }))
	local, err := planner.Plan(logout.Request{Scope: logout.ScopeLocal, TenantID: "acme", AppID: "console", AccountID: "account-1", SessionID: "session-1"}, "account-1")
	mustNoError(t, err)
	if !local.Complete || len(local.Effects) != 2 || local.Effects[0].Type != logout.EffectRevokeSession {
		t.Fatalf("local logout=%#v", local)
	}
	tenantResult, err := planner.Plan(logout.Request{Scope: logout.ScopeTenant, TenantID: "acme", AccountID: "account-1"}, "account-1")
	mustNoError(t, err)
	if !tenantResult.Complete || len(tenantResult.Effects) != 2 || tenantResult.Effects[0].Type != logout.EffectRevokeTenantSessions {
		t.Fatalf("tenant logout=%#v", tenantResult)
	}
	partial, err := planner.Plan(logout.Request{Scope: logout.ScopeGlobal, TenantID: "acme", AccountID: "account-1", Provider: logout.ProviderCapability{ProviderID: "workforce", BrokerSessionID: "broker-1"}}, "account-1")
	mustNoError(t, err)
	if partial.Complete || partial.PartialReason == "" || len(partial.Effects) != 3 {
		t.Fatalf("partial global logout=%#v", partial)
	}
	global, err := planner.Plan(logout.Request{Scope: logout.ScopeGlobal, TenantID: "acme", AccountID: "account-1", Provider: logout.ProviderCapability{ProviderID: "workforce", SupportsBackChannel: true}}, "account-1")
	mustNoError(t, err)
	if !global.Complete || len(global.Effects) != 3 || global.Effects[2].Type != logout.EffectIDPBackChannelLogout || len(global.AuditEvents) != 1 {
		t.Fatalf("complete global logout=%#v", global)
	}
}

func signClientAssertion(t *testing.T, signer crypto.Signer, algorithm keyring.Algorithm, keyID, clientID, audience, tokenID string, now time.Time) string {
	t.Helper()
	header, err := json.Marshal(map[string]any{"alg": string(algorithm), "kid": keyID, "typ": "JWT"})
	mustNoError(t, err)
	claims, err := json.Marshal(map[string]any{
		"iss": clientID, "sub": clientID, "aud": audience, "iat": now.Unix(), "exp": now.Add(30 * time.Second).Unix(), "jti": tokenID,
	})
	mustNoError(t, err)
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	var signature []byte
	switch algorithm {
	case keyring.AlgorithmEdDSA:
		signature, err = signer.Sign(rand.Reader, []byte(input), crypto.Hash(0))
	case keyring.AlgorithmRS256:
		digest := sha256.Sum256([]byte(input))
		signature, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	default:
		t.Fatalf("unsupported test algorithm %s", algorithm)
	}
	mustNoError(t, err)
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}
