package oauthflow

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/credential"
	"github.com/watertreestar/authz-sdk/credential/apikey"
	"github.com/watertreestar/authz-sdk/credential/refresh"
)

type refreshKeys struct{}

func (refreshKeys) ActiveDigestKey(context.Context) (apikey.DigestKey, error) {
	return apikey.DigestKey{ID: "refresh-key", Value: []byte("0123456789abcdef0123456789abcdef")}, nil
}

func (refreshKeys) DigestKeyByID(context.Context, string) (apikey.DigestKey, error) {
	return apikey.DigestKey{ID: "refresh-key", Value: []byte("0123456789abcdef0123456789abcdef")}, nil
}

func TestExchangeRefreshTokenNarrowsAndRevokesOnReplay(t *testing.T) {
	now := time.Date(2026, 10, 29, 13, 0, 0, 0, time.UTC)
	refreshMachine, err := refresh.NewMachine(refresh.Config{Keys: refreshKeys{}, MaxFamilyTTL: 24 * time.Hour, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	authenticatedAt := now.Add(-10 * time.Minute)
	issued, err := refreshMachine.Issue(context.Background(), refresh.State{}, refresh.IssueRequest{
		Subject:  credential.SubjectRef{Type: credential.SubjectUser, ID: "user-1", TenantID: "tenant-1"},
		ClientID: "client-1", Audience: []string{"api", "reports"}, Scopes: []string{"read", "profile"},
		TTL: time.Hour, AuthenticatedAt: authenticatedAt, AuthenticationMethods: []string{"password", "totp"}, AuthenticationAssurance: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	oauthState := refreshOAuthState()
	machine := NewMachine(WithClock(func() time.Time { return now }))
	input := ClientAuthenticationInput{Method: AuthMethodPrivateKeyJWT, Credential: "assertion"}
	if _, _, _, err := machine.ExchangeRefreshToken(context.Background(), oauthState, refreshMachine, issued.State, RefreshExchangeRequest{TenantID: "tenant-1", ClientID: "client-1", Token: issued.Plaintext}); !errors.Is(err, ErrClientInvalid) {
		t.Fatalf("confidential refresh without verifier err=%v", err)
	}
	rejecting := clientAuthenticationVerifierFunc(func(context.Context, ClientDefinition, ClientAuthenticationInput) (ClientAuthenticationEvidence, error) {
		return ClientAuthenticationEvidence{}, errors.New("assertion rejected")
	})
	if rejected, _, _, err := machine.ExchangeRefreshTokenWithVerifier(context.Background(), oauthState, refreshMachine, issued.State, RefreshExchangeRequest{TenantID: "tenant-1", ClientID: "client-1", Token: issued.Plaintext}, input, rejecting); !errors.Is(err, ErrClientInvalid) || rejected.Version != issued.State.Version {
		t.Fatalf("refresh verifier error state=%#v err=%v", rejected, err)
	}
	next, result, events, err := machine.ExchangeRefreshTokenWithVerifier(context.Background(), oauthState, refreshMachine, issued.State, RefreshExchangeRequest{
		TenantID: "tenant-1", ClientID: "client-1", Token: issued.Plaintext, Scopes: []string{"read"}, Audiences: []string{"api"}, Actor: "client-1",
	}, input, refreshClientVerifier(now))
	if err != nil || result.ReuseDetected || result.ReplacementToken == "" || len(events) != 1 {
		t.Fatalf("exchange result=%#v events=%#v err=%v", result, events, err)
	}
	if result.Intent.ClientID != "client-1" || result.Intent.SubjectID != "user-1" || len(result.Intent.Scopes) != 1 || result.Intent.Scopes[0] != "read" || len(result.Intent.Audiences) != 1 || result.Intent.Audiences[0] != "api" || !result.Intent.AuthenticatedAt.Equal(authenticatedAt) || len(result.Intent.AuthenticationMethods) != 2 || result.Intent.AuthenticationAssurance != 2 {
		t.Fatalf("intent=%#v", result.Intent)
	}

	replayed, replay, replayEvents, err := machine.ExchangeRefreshTokenWithVerifier(context.Background(), oauthState, refreshMachine, next, RefreshExchangeRequest{
		TenantID: "tenant-1", ClientID: "client-1", Token: issued.Plaintext, Actor: "attacker",
	}, input, refreshClientVerifier(now))
	if err != nil || !replay.ReuseDetected || replay.ReplacementToken != "" || len(replayEvents) != 1 || replayed.Families[0].Status != refresh.FamilyRevoked {
		t.Fatalf("replay result=%#v state=%#v events=%#v err=%v", replay, replayed, replayEvents, err)
	}
}

func TestExchangeRefreshTokenAllowsBoundPublicClientWithoutClientProof(t *testing.T) {
	now := time.Date(2026, 10, 30, 9, 0, 0, 0, time.UTC)
	refreshMachine, err := refresh.NewMachine(refresh.Config{Keys: refreshKeys{}, MaxFamilyTTL: 24 * time.Hour, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := refreshMachine.Issue(context.Background(), refresh.State{}, refresh.IssueRequest{
		Subject: credential.SubjectRef{Type: credential.SubjectUser, ID: "user-1", TenantID: "tenant-1"}, ClientID: "mobile", Audience: []string{"api"}, Scopes: []string{"read"}, TTL: time.Hour,
		AuthenticatedAt: now.Add(-time.Minute), AuthenticationMethods: []string{"password"}, AuthenticationAssurance: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	client := ClientDefinition{ID: "mobile", TenantID: "tenant-1", Type: ClientPublic, Status: ClientActive, GrantTypes: []GrantType{GrantRefreshToken}, AuthenticationMethods: []ClientAuthenticationMethod{AuthMethodNone}, AllowedScopes: []string{"read"}, AllowedAudiences: []string{"api"}}
	machine := NewMachine(WithClock(func() time.Time { return now }))
	_, result, _, err := machine.ExchangeRefreshToken(context.Background(), State{Clients: []ClientDefinition{client}}, refreshMachine, issued.State, RefreshExchangeRequest{TenantID: "tenant-1", ClientID: "mobile", Token: issued.Plaintext})
	if err != nil || result.Intent.ClientID != "mobile" || result.ReplacementToken == "" {
		t.Fatalf("result=%#v err=%v", result, err)
	}
}

func TestExchangeRefreshTokenRejectsClientAndPrivilegeExpansion(t *testing.T) {
	now := time.Date(2026, 10, 29, 13, 0, 0, 0, time.UTC)
	refreshMachine, err := refresh.NewMachine(refresh.Config{Keys: refreshKeys{}, MaxFamilyTTL: 24 * time.Hour, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := refreshMachine.Issue(context.Background(), refresh.State{}, refresh.IssueRequest{
		Subject:  credential.SubjectRef{Type: credential.SubjectUser, ID: "user-1", TenantID: "tenant-1"},
		ClientID: "client-1", Audience: []string{"api"}, Scopes: []string{"read"}, TTL: time.Hour,
		AuthenticatedAt: now.Add(-time.Minute), AuthenticationMethods: []string{"password"}, AuthenticationAssurance: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	machine := NewMachine(WithClock(func() time.Time { return now }))
	tests := []struct {
		name    string
		request RefreshExchangeRequest
		want    error
	}{
		{name: "different client", request: RefreshExchangeRequest{TenantID: "tenant-1", ClientID: "client-2", Token: issued.Plaintext}, want: refresh.ErrInvalidToken},
		{name: "scope expansion", request: RefreshExchangeRequest{TenantID: "tenant-1", ClientID: "client-1", Token: issued.Plaintext, Scopes: []string{"read", "admin"}}, want: ErrInvalid},
		{name: "audience expansion", request: RefreshExchangeRequest{TenantID: "tenant-1", ClientID: "client-1", Token: issued.Plaintext, Audiences: []string{"api", "admin-api"}}, want: ErrInvalid},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			state, result, events, err := machine.ExchangeRefreshTokenWithVerifier(context.Background(), refreshOAuthState(), refreshMachine, issued.State, test.request, ClientAuthenticationInput{Method: AuthMethodPrivateKeyJWT, Credential: "assertion"}, refreshClientVerifier(now))
			if !errors.Is(err, test.want) || state.Version != issued.State.Version || result.ReplacementToken != "" || len(events) != 0 {
				t.Fatalf("state=%#v result=%#v events=%#v err=%v", state, result, events, err)
			}
		})
	}
}

func TestAccessTokenIdentityValidationAndProjection(t *testing.T) {
	now := time.Date(2026, 10, 29, 13, 0, 0, 0, time.UTC)
	valid := TokenIssueIntent{TenantID: "tenant-1", ClientID: "client-1", SubjectID: "user-1", Scopes: []string{"read"}, Audiences: []string{"api"}, Nonce: "nonce", AuthenticatedAt: now, AuthenticationMethods: []string{"password", "totp"}, AuthenticationAssurance: 2}
	identity, err := AccessTokenIdentity(valid, "app-1", now.Add(time.Hour))
	if err != nil || identity.ClientID != valid.ClientID || identity.Nonce != valid.Nonce || identity.Subject.ID != valid.SubjectID || len(identity.AuthenticationMethods) != 2 || identity.AuthenticationAssurance != 2 {
		t.Fatalf("identity=%#v err=%v", identity, err)
	}
	invalid := []TokenIssueIntent{
		func() TokenIssueIntent { value := valid; value.TenantID = ""; return value }(),
		func() TokenIssueIntent { value := valid; value.ClientID = ""; return value }(),
		func() TokenIssueIntent { value := valid; value.SubjectID = ""; return value }(),
		func() TokenIssueIntent { value := valid; value.Scopes = nil; return value }(),
		func() TokenIssueIntent { value := valid; value.Audiences = nil; return value }(),
		func() TokenIssueIntent { value := valid; value.AuthenticatedAt = time.Time{}; return value }(),
		func() TokenIssueIntent { value := valid; value.AuthenticationMethods = nil; return value }(),
		func() TokenIssueIntent { value := valid; value.AuthenticationAssurance = 0; return value }(),
	}
	for _, intent := range invalid {
		if _, err := AccessTokenIdentity(intent, "app-1", now.Add(time.Hour)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("accepted invalid intent %#v: %v", intent, err)
		}
	}
	if _, err := AccessTokenIdentity(valid, "app-1", now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("accepted non-increasing expiry: %v", err)
	}
}

func TestSubjectAuthenticationFromSecurityContextIsConservative(t *testing.T) {
	now := time.Date(2026, 10, 30, 8, 0, 0, 0, time.UTC)
	security := authn.SecurityContext{
		Principal: authn.Principal{Type: authn.PrincipalUser, ID: "user-1", TenantID: "tenant-1"},
		Credential: authn.CredentialContext{Evidence: []authn.AuthenticationEvidence{
			{Method: authn.MethodPassword, Assurance: 1, AuthenticatedAt: now.Add(-time.Hour)},
			{Method: authn.MethodTOTP, Assurance: 2, AuthenticatedAt: now.Add(-time.Minute)},
		}},
	}
	evidence, err := SubjectAuthenticationFromSecurityContext(security)
	if err != nil || !evidence.AuthenticatedAt.Equal(now.Add(-time.Hour)) || evidence.Assurance != 2 || len(evidence.Methods) != 2 {
		t.Fatalf("evidence=%#v err=%v", evidence, err)
	}
	security.Principal.Actor = &authn.Principal{Type: authn.PrincipalService, ID: "actor", TenantID: "tenant-1"}
	if _, err := SubjectAuthenticationFromSecurityContext(security); !errors.Is(err, ErrInvalid) {
		t.Fatalf("delegated context err=%v", err)
	}
}

func refreshClientVerifier(now time.Time) ClientAuthenticationVerifier {
	return clientAuthenticationVerifierFunc(func(_ context.Context, client ClientDefinition, input ClientAuthenticationInput) (ClientAuthenticationEvidence, error) {
		if input.Credential != "assertion" {
			return ClientAuthenticationEvidence{}, errors.New("bad assertion")
		}
		return ClientAuthenticationEvidence{ClientID: client.ID, Method: input.Method, VerificationID: "jti-" + client.ID, VerifiedAt: now}, nil
	})
}

func refreshOAuthState() State {
	client := func(id string) ClientDefinition {
		return ClientDefinition{
			ID: id, TenantID: "tenant-1", Name: id, Type: ClientConfidential, Status: ClientActive,
			GrantTypes: []GrantType{GrantRefreshToken}, AuthenticationMethods: []ClientAuthenticationMethod{AuthMethodPrivateKeyJWT},
			AllowedScopes: []string{"read", "profile"}, AllowedAudiences: []string{"api", "reports"},
		}
	}
	return State{Clients: []ClientDefinition{client("client-1"), client("client-2")}}
}
