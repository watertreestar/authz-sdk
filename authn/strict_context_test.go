package authn

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestManagerNeverSynthesizesEvidence(t *testing.T) {
	principal := Principal{Type: PrincipalUser, ID: "alice", TenantID: "acme"}
	now := time.Now()
	for _, proof := range []AuthenticationEvidence{{}, {Method: MethodPassword, Assurance: 1}, {Method: MethodPassword, Assurance: 1, AuthenticatedAt: now.Add(time.Hour)}} {
		manager := mustManager(t, ModeFirst, fakeAuthenticator{name: "password", method: MethodPassword, result: AuthenticatedContext(SecurityContext{Principal: principal, Credential: CredentialContext{Evidence: []AuthenticationEvidence{proof}}})})
		result := manager.Authenticate(context.Background(), AuthRequest{TenantID: "acme"})
		if result.Status != AuthRejected || !errors.Is(result.Err, ErrInvalidCredentials) {
			t.Fatalf("fabricated proof: %+v", result)
		}
	}
	empty := mustManager(t, ModeFirst, fakeAuthenticator{name: "password", method: MethodPassword, result: AuthenticatedContext(SecurityContext{Principal: principal})})
	if result := empty.Authenticate(context.Background(), AuthRequest{}); result.Status != AuthRejected {
		t.Fatal("accepted missing evidence")
	}
}

func TestUnrestrictedBoundaryMustBeExplicit(t *testing.T) {
	principal := Principal{Type: PrincipalUser, ID: "alice"}
	zero := SecurityContext{Principal: principal}
	unrestricted := SecurityContext{Principal: principal, Credential: CredentialContext{ScopeUnrestricted: true, AudienceUnrestricted: true}}
	bounded := SecurityContext{Principal: principal, Credential: CredentialContext{Scopes: []string{"read"}, Audience: []string{"api"}}}
	for _, pair := range [][2]SecurityContext{{zero, bounded}, {bounded, zero}} {
		got := mergeSecurityContexts(pair[0], pair[1])
		if got.Credential.ScopeUnrestricted || len(got.Credential.Scopes) != 0 || got.Credential.AudienceUnrestricted || len(got.Credential.Audience) != 0 {
			t.Fatal("zero value broadened access")
		}
	}
	got := mergeSecurityContexts(unrestricted, bounded)
	if got.Credential.ScopeUnrestricted || len(got.Credential.Scopes) != 1 || got.Credential.AudienceUnrestricted || len(got.Credential.Audience) != 1 {
		t.Fatal("explicit unbounded proof broadened bounded credential")
	}
}
