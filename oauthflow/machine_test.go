package oauthflow

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
)

type clientAuthenticationVerifierFunc func(context.Context, ClientDefinition, ClientAuthenticationInput) (ClientAuthenticationEvidence, error)

func (f clientAuthenticationVerifierFunc) VerifyClientAuthentication(ctx context.Context, client ClientDefinition, input ClientAuthenticationInput) (ClientAuthenticationEvidence, error) {
	return f(ctx, client, input)
}

func TestPublicClientAuthorizationCodePKCEFlow(t *testing.T) {
	now := time.Date(2026, 10, 28, 8, 0, 0, 0, time.UTC)
	machine := NewMachine(WithClock(func() time.Time { return now }))
	state, events, err := machine.RegisterClient(State{}, publicClient(), "admin")
	if err != nil || len(events) != 1 || events[0].Outcome != audit.OutcomeSuccess {
		t.Fatalf("state=%+v events=%+v err=%v", state, events, err)
	}
	state, _, err = machine.ActivateClient(state, "mobile", "admin")
	if err != nil {
		t.Fatal(err)
	}
	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"
	request := authorizationRequest(verifier)
	if _, err = machine.ValidateAuthorizationRequest(state, request); err != nil {
		t.Fatal(err)
	}
	state, _, err = machine.RequestConsent(state, Consent{ID: "consent-1", SubjectID: "user-1", ExpiresAt: now.Add(time.Hour)}, request, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = machine.ApproveConsent(state, "consent-1", request.Scopes, request.Audiences, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	plaintext := "authorization-code-value-with-at-least-32-bytes"
	authenticatedAt := now.Add(-30 * time.Minute)
	state, _, err = machine.IssueAuthorizationCode(state, plaintext, CodeIssueRequest{ID: "code-1", ConsentID: "consent-1", SubjectID: "user-1", Authorization: request, Authentication: subjectAuthentication(authenticatedAt, "user-1"), ExpiresAt: now.Add(5 * time.Minute)}, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if state.Codes[0].CodeDigest == plaintext || state.Codes[0].CodeDigest == "" {
		t.Fatal("authorization code plaintext entered state")
	}
	issuedState := state
	revokedConsent, _, revokeErr := machine.RevokeConsent(state, "consent-1", "user-1")
	if revokeErr != nil {
		t.Fatal(revokeErr)
	}
	if _, _, _, exchangeErr := machine.ExchangeAuthorizationCode(revokedConsent, CodeExchangeRequest{ExpectedStateVersion: revokedConsent.Version, TenantID: "tenant-1", ClientID: "mobile", RedirectURI: request.RedirectURI, Code: plaintext, CodeVerifier: verifier, AuthenticationMethod: AuthMethodNone}, "mobile"); !errors.Is(exchangeErr, ErrConsentRequired) {
		t.Fatalf("revoked consent accepted: %v", exchangeErr)
	}
	state, intent, events, err := machine.ExchangeAuthorizationCode(state, CodeExchangeRequest{ExpectedStateVersion: state.Version, TenantID: "tenant-1", ClientID: "mobile", RedirectURI: "com.example.app:/oauth/callback", Code: plaintext, CodeVerifier: verifier, AuthenticationMethod: AuthMethodNone}, "mobile")
	if err != nil || intent.SubjectID != "user-1" || len(events) != 1 || state.Codes[0].Status != CodeConsumed {
		t.Fatalf("state=%+v intent=%+v events=%+v err=%v", state, intent, events, err)
	}
	if !intent.AuthenticatedAt.Equal(authenticatedAt) || len(intent.AuthenticationMethods) != 2 || intent.AuthenticationMethods[0] != "password" || intent.AuthenticationMethods[1] != "totp" || intent.AuthenticationAssurance != 2 {
		t.Fatalf("authentication evidence was not preserved: %#v", intent)
	}
	if _, _, _, err = machine.ExchangeAuthorizationCode(state, CodeExchangeRequest{ExpectedStateVersion: state.Version, TenantID: "tenant-1", ClientID: "mobile", RedirectURI: "com.example.app:/oauth/callback", Code: plaintext, CodeVerifier: verifier, AuthenticationMethod: AuthMethodNone}, "mobile"); !errors.Is(err, ErrCodeReplay) {
		t.Fatalf("expected replay rejection, got %v", err)
	}
	if _, _, _, err = machine.ExchangeAuthorizationCode(issuedState, CodeExchangeRequest{ExpectedStateVersion: issuedState.Version - 1, TenantID: "tenant-1", ClientID: "mobile", RedirectURI: "com.example.app:/oauth/callback", Code: plaintext, CodeVerifier: verifier, AuthenticationMethod: AuthMethodNone}, "mobile"); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("expected version conflict, got %v", err)
	}
	if _, _, _, err = machine.ExchangeAuthorizationCode(issuedState, CodeExchangeRequest{ExpectedStateVersion: issuedState.Version, TenantID: "tenant-1", ClientID: "mobile", RedirectURI: "com.example.app:/oauth/callback", Code: plaintext, CodeVerifier: verifier + "x", AuthenticationMethod: AuthMethodNone}, "mobile"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected verifier rejection, got %v", err)
	}
	if _, _, _, err = machine.ExchangeAuthorizationCode(issuedState, CodeExchangeRequest{ExpectedStateVersion: issuedState.Version, TenantID: "tenant-1", ClientID: "mobile", RedirectURI: "com.example.app:/wrong", Code: plaintext, CodeVerifier: verifier, AuthenticationMethod: AuthMethodNone}, "mobile"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected redirect rejection, got %v", err)
	}
}

func TestAuthorizationRequestAndConsentFailClosed(t *testing.T) {
	now := time.Date(2026, 10, 28, 8, 0, 0, 0, time.UTC)
	machine := NewMachine(WithClock(func() time.Time { return now }))
	state, _, err := machine.RegisterClient(State{}, publicClient(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	state, _, _ = machine.ActivateClient(state, "mobile", "admin")
	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"
	valid := authorizationRequest(verifier)
	cases := []AuthorizationRequest{
		func() AuthorizationRequest {
			value := valid
			value.RedirectURI = "com.example.app:/wrong"
			return value
		}(),
		func() AuthorizationRequest { value := valid; value.ResponseType = "token"; return value }(),
		func() AuthorizationRequest { value := valid; value.Scopes = []string{"admin"}; return value }(),
		func() AuthorizationRequest { value := valid; value.Audiences = []string{"other"}; return value }(),
		func() AuthorizationRequest { value := valid; value.State = ""; return value }(),
		func() AuthorizationRequest { value := valid; value.Nonce = ""; return value }(),
		func() AuthorizationRequest { value := valid; value.CodeChallengeMethod = "plain"; return value }(),
	}
	for _, request := range cases {
		if _, err = machine.ValidateAuthorizationRequest(state, request); !errors.Is(err, ErrInvalid) {
			t.Fatalf("expected request rejection for %+v, got %v", request, err)
		}
	}
	state, _, err = machine.RequestConsent(state, Consent{ID: "consent-1", SubjectID: "user-1", ExpiresAt: now.Add(time.Hour)}, valid, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = machine.ApproveConsent(state, "consent-1", []string{"openid", "profile", "admin"}, []string{"api"}, "user-1"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected scope expansion rejection, got %v", err)
	}
	if _, _, err = machine.ApproveConsent(state, "consent-1", []string{"openid"}, []string{"api", "other"}, "user-1"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected audience expansion rejection, got %v", err)
	}
}

func TestClientLifecycleRedirectRulesAndProjection(t *testing.T) {
	machine := NewMachine()
	invalid := publicClient()
	invalid.RedirectURIs = []string{"http://example.com/callback"}
	if _, events, err := machine.RegisterClient(State{}, invalid, "admin"); !errors.Is(err, ErrClientInvalid) || len(events) != 1 || events[0].Outcome != audit.OutcomeDenied {
		t.Fatalf("events=%+v err=%v", events, err)
	}
	confidential := ClientDefinition{ID: "service", TenantID: "tenant-1", AppID: "app-1", Name: "service", Type: ClientConfidential, GrantTypes: []GrantType{GrantClientCredentials}, AuthenticationMethods: []ClientAuthenticationMethod{AuthMethodPrivateKeyJWT}, AllowedScopes: []string{"read"}, AllowedAudiences: []string{"api"}, PKCEPolicy: PKCEOptional}
	state, _, err := machine.RegisterClient(State{}, confidential, "admin")
	if err != nil {
		t.Fatal(err)
	}
	state, _, _ = machine.ActivateClient(state, "service", "admin")
	projected, err := M2MClient(state.Clients[0])
	if err != nil || !projected.Enabled || projected.Attributes["app_id"] != "app-1" {
		t.Fatalf("projected=%+v err=%v", projected, err)
	}
	state, _, err = machine.SuspendClient(state, "service", "admin")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = machine.ActivateClient(state, "service", "admin")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = machine.RevokeClient(state, "service", "admin")
	if err != nil || state.Clients[0].Status != ClientRevoked {
		t.Fatalf("state=%+v err=%v", state, err)
	}
	if _, err = M2MClient(state.Clients[0]); !errors.Is(err, ErrClientInvalid) {
		t.Fatalf("expected projection rejection, got %v", err)
	}
}

func TestConfidentialCodeExchangeRequiresVerifiedClientAuthentication(t *testing.T) {
	now := time.Date(2026, 10, 29, 12, 0, 0, 0, time.UTC)
	machine := NewMachine(WithClock(func() time.Time { return now }))
	client := publicClient()
	client.ID = "web"
	client.AppID = "web-app"
	client.Name = "web"
	client.Type = ClientConfidential
	client.AuthenticationMethods = []ClientAuthenticationMethod{AuthMethodPrivateKeyJWT}
	client.PKCEPolicy = PKCEOptional
	state, _, err := machine.RegisterClient(State{}, client, "admin")
	if err != nil {
		t.Fatal(err)
	}
	state, _, _ = machine.ActivateClient(state, client.ID, "admin")
	request := authorizationRequest("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")
	request.ClientID = client.ID
	request.CodeChallenge = ""
	request.CodeChallengeMethod = ""
	state, _, err = machine.RequestConsent(state, Consent{ID: "consent-web", SubjectID: "user-1", ExpiresAt: now.Add(time.Hour)}, request, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	state, _, _ = machine.ApproveConsent(state, "consent-web", request.Scopes, request.Audiences, "user-1")
	plaintext := "confidential-authorization-code-value"
	state, _, err = machine.IssueAuthorizationCode(state, plaintext, CodeIssueRequest{ID: "code-web", ConsentID: "consent-web", SubjectID: "user-1", Authorization: request, Authentication: subjectAuthentication(now.Add(-time.Hour), "user-1"), ExpiresAt: now.Add(time.Minute)}, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	exchange := CodeExchangeRequest{ExpectedStateVersion: state.Version, TenantID: client.TenantID, ClientID: client.ID, RedirectURI: request.RedirectURI, Code: plaintext, AuthenticationMethod: AuthMethodPrivateKeyJWT}
	if _, _, _, err = machine.ExchangeAuthorizationCode(state, exchange, client.ID); !errors.Is(err, ErrClientInvalid) {
		t.Fatalf("unverified confidential exchange error = %v", err)
	}
	rejectingVerifier := clientAuthenticationVerifierFunc(func(context.Context, ClientDefinition, ClientAuthenticationInput) (ClientAuthenticationEvidence, error) {
		return ClientAuthenticationEvidence{}, errors.New("signature rejected")
	})
	if rejected, _, _, err := machine.ExchangeAuthorizationCodeWithVerifier(context.Background(), state, exchange, ClientAuthenticationInput{Method: AuthMethodPrivateKeyJWT, Credential: "bad-assertion"}, rejectingVerifier, client.ID); !errors.Is(err, ErrClientInvalid) || rejected.Version != state.Version {
		t.Fatalf("verifier error state=%#v err=%v", rejected, err)
	}
	verifier := clientAuthenticationVerifierFunc(func(_ context.Context, got ClientDefinition, input ClientAuthenticationInput) (ClientAuthenticationEvidence, error) {
		if got.ID != client.ID || input.Credential != "signed-assertion" {
			return ClientAuthenticationEvidence{}, errors.New("unexpected input")
		}
		return ClientAuthenticationEvidence{ClientID: client.ID, Method: input.Method, VerificationID: "assertion-jti", VerifiedAt: now}, nil
	})
	next, intent, _, err := machine.ExchangeAuthorizationCodeWithVerifier(context.Background(), state, exchange, ClientAuthenticationInput{Method: AuthMethodPrivateKeyJWT, Credential: "signed-assertion"}, verifier, client.ID)
	if err != nil || next.Version != state.Version+1 || intent.ClientID != client.ID {
		t.Fatalf("verified exchange: intent=%#v err=%v", intent, err)
	}
}

func TestClientAuthenticationEvidenceFreshness(t *testing.T) {
	now := time.Date(2026, 10, 29, 12, 0, 0, 0, time.UTC)
	client := ClientDefinition{ID: "web", Type: ClientConfidential, AuthenticationMethods: []ClientAuthenticationMethod{AuthMethodMTLS}}
	input := ClientAuthenticationInput{Method: AuthMethodMTLS}
	invalid := []ClientAuthenticationEvidence{
		{ClientID: "other", Method: AuthMethodMTLS, VerificationID: "v", VerifiedAt: now},
		{ClientID: "web", Method: AuthMethodPrivateKeyJWT, VerificationID: "v", VerifiedAt: now},
		{ClientID: "web", Method: AuthMethodMTLS, VerifiedAt: now},
		{ClientID: "web", Method: AuthMethodMTLS, VerificationID: "v", VerifiedAt: now.Add(-6 * time.Minute)},
		{ClientID: "web", Method: AuthMethodMTLS, VerificationID: "v", VerifiedAt: now.Add(time.Second)},
	}
	for _, evidence := range invalid {
		if validClientAuthenticationEvidence(client, input, evidence, now) {
			t.Fatalf("accepted evidence %#v", evidence)
		}
	}
}

func TestIssueAuthorizationCodeRequiresTrustedSubjectAuthentication(t *testing.T) {
	now := time.Date(2026, 10, 30, 8, 0, 0, 0, time.UTC)
	machine := NewMachine(WithClock(func() time.Time { return now }))
	state, _, err := machine.RegisterClient(State{}, publicClient(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	state, _, _ = machine.ActivateClient(state, "mobile", "admin")
	request := authorizationRequest("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")
	state, _, err = machine.RequestConsent(state, Consent{ID: "consent-1", SubjectID: "user-1", ExpiresAt: now.Add(time.Hour)}, request, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = machine.ApproveConsent(state, "consent-1", request.Scopes, request.Audiences, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	valid := subjectAuthentication(now.Add(-time.Minute), "user-1")
	invalid := []SubjectAuthenticationEvidence{
		{},
		func() SubjectAuthenticationEvidence { value := valid; value.TenantID = "other"; return value }(),
		func() SubjectAuthenticationEvidence { value := valid; value.SubjectID = "other"; return value }(),
		func() SubjectAuthenticationEvidence {
			value := valid
			value.AuthenticatedAt = now.Add(time.Second)
			return value
		}(),
		func() SubjectAuthenticationEvidence { value := valid; value.Methods = nil; return value }(),
		func() SubjectAuthenticationEvidence { value := valid; value.Assurance = 0; return value }(),
	}
	for _, evidence := range invalid {
		next, _, err := machine.IssueAuthorizationCode(state, "authorization-code-value-with-at-least-32-bytes", CodeIssueRequest{
			ID: "code-1", ConsentID: "consent-1", SubjectID: "user-1", Authorization: request, Authentication: evidence, ExpiresAt: now.Add(5 * time.Minute),
		}, "user-1")
		if !errors.Is(err, ErrInvalid) || next.Version != state.Version {
			t.Fatalf("accepted evidence=%#v state=%#v err=%v", evidence, next, err)
		}
	}
}

func TestAuthorizationCodeExpiredRevokedAndWrongClient(t *testing.T) {
	now := time.Date(2026, 10, 28, 8, 0, 0, 0, time.UTC)
	machine := NewMachine(WithClock(func() time.Time { return now }))
	state, plaintext, verifier := issuedCodeState(t, machine, now)
	if _, _, _, err := machine.ExchangeAuthorizationCode(state, CodeExchangeRequest{ExpectedStateVersion: state.Version, TenantID: "tenant-1", ClientID: "other", RedirectURI: "com.example.app:/oauth/callback", Code: plaintext, CodeVerifier: verifier, AuthenticationMethod: AuthMethodNone}, "other"); !errors.Is(err, ErrClientInvalid) {
		t.Fatalf("expected client rejection, got %v", err)
	}
	revoked, _, err := machine.RevokeAuthorizationCode(state, "code-1", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = machine.ExchangeAuthorizationCode(revoked, CodeExchangeRequest{ExpectedStateVersion: revoked.Version, TenantID: "tenant-1", ClientID: "mobile", RedirectURI: "com.example.app:/oauth/callback", Code: plaintext, CodeVerifier: verifier, AuthenticationMethod: AuthMethodNone}, "mobile"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected revoked code rejection, got %v", err)
	}
	now = now.Add(6 * time.Minute)
	expired, _, err := machine.ExpireAuthorizationCode(state, "code-1", "system")
	if err != nil || expired.Codes[0].Status != CodeExpired {
		t.Fatalf("state=%+v err=%v", expired, err)
	}
}

func TestConsentDenyRevokeAndExpire(t *testing.T) {
	now := time.Date(2026, 10, 28, 8, 0, 0, 0, time.UTC)
	machine := NewMachine(WithClock(func() time.Time { return now }))
	state, _, err := machine.RegisterClient(State{}, publicClient(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = machine.ActivateClient(state, "mobile", "admin")
	if err != nil {
		t.Fatal(err)
	}
	request := authorizationRequest("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")
	for _, id := range []string{"deny", "revoke", "expire"} {
		state, _, err = machine.RequestConsent(state, Consent{ID: id, SubjectID: "user", ExpiresAt: now.Add(time.Minute)}, request, "user")
		if err != nil {
			t.Fatal(err)
		}
	}
	state, _, err = machine.DenyConsent(state, "deny", "user")
	if err != nil || state.Consents[0].Status != ConsentDenied {
		t.Fatalf("state=%+v err=%v", state, err)
	}
	state, _, err = machine.ApproveConsent(state, "revoke", request.Scopes, request.Audiences, "user")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = machine.RevokeConsent(state, "revoke", "user")
	if err != nil || state.Consents[1].Status != ConsentRevoked {
		t.Fatalf("state=%+v err=%v", state, err)
	}
	now = now.Add(2 * time.Minute)
	state, _, err = machine.ExpireConsent(state, "expire", "system")
	if err != nil || state.Consents[2].Status != ConsentExpired {
		t.Fatalf("state=%+v err=%v", state, err)
	}
}

func publicClient() ClientDefinition {
	return ClientDefinition{ID: "mobile", TenantID: "tenant-1", AppID: "app-mobile", Name: "mobile", Type: ClientPublic, RedirectURIs: []string{"com.example.app:/oauth/callback", "http://127.0.0.1:8765/callback"}, GrantTypes: []GrantType{GrantAuthorizationCode}, AuthenticationMethods: []ClientAuthenticationMethod{AuthMethodNone}, AllowedScopes: []string{"openid", "profile"}, AllowedAudiences: []string{"api"}, PKCEPolicy: PKCERequired}
}

func authorizationRequest(verifier string) AuthorizationRequest {
	return AuthorizationRequest{TenantID: "tenant-1", ClientID: "mobile", RedirectURI: "com.example.app:/oauth/callback", ResponseType: "code", Scopes: []string{"openid", "profile"}, Audiences: []string{"api"}, State: "state-reference", Nonce: "nonce-reference", CodeChallenge: digest(verifier), CodeChallengeMethod: PKCEMethodS256}
}

func issuedCodeState(t *testing.T, machine *Machine, now time.Time) (State, string, string) {
	t.Helper()
	state, _, err := machine.RegisterClient(State{}, publicClient(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	state, _, _ = machine.ActivateClient(state, "mobile", "admin")
	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"
	request := authorizationRequest(verifier)
	state, _, err = machine.RequestConsent(state, Consent{ID: "consent-1", SubjectID: "user-1", ExpiresAt: now.Add(time.Hour)}, request, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = machine.ApproveConsent(state, "consent-1", request.Scopes, request.Audiences, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	plaintext := "authorization-code-value-with-at-least-32-bytes"
	state, _, err = machine.IssueAuthorizationCode(state, plaintext, CodeIssueRequest{ID: "code-1", ConsentID: "consent-1", SubjectID: "user-1", Authorization: request, Authentication: subjectAuthentication(now, "user-1"), ExpiresAt: now.Add(5 * time.Minute)}, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	return state, plaintext, verifier
}

func subjectAuthentication(at time.Time, subjectID string) SubjectAuthenticationEvidence {
	return SubjectAuthenticationEvidence{TenantID: "tenant-1", SubjectID: subjectID, AuthenticatedAt: at, Methods: []string{"totp", "password"}, Assurance: 2}
}
