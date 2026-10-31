package authn

import (
	"slices"
	"testing"
	"time"
)

func TestMergeSecurityContextsIntersectsCredentialBoundaries(t *testing.T) {
	early := time.Date(2026, 10, 24, 11, 0, 0, 0, time.UTC)
	late := early.Add(time.Hour)
	principal := Principal{Type: PrincipalUser, ID: "u1", TenantID: "t1"}
	left := SecurityContext{
		Principal: principal,
		Credential: CredentialContext{
			Kind: "session", ScopeUnrestricted: false, Scopes: []string{"order:read", "order:cancel"},
			AudienceUnrestricted: false, Audience: []string{"orders", "admin"}, ExpiresAt: late,
		},
	}
	right := SecurityContext{
		Principal: principal,
		Credential: CredentialContext{
			Kind: "api_key", ScopeUnrestricted: false, Scopes: []string{"order:read", "profile:read"},
			AudienceUnrestricted: false, Audience: []string{"orders"}, ExpiresAt: early,
		},
	}

	merged := mergeSecurityContexts(left, right)
	if merged.Credential.ScopeUnrestricted || !slices.Equal(merged.Credential.Scopes, []string{"order:read"}) {
		t.Fatalf("scopes = %#v", merged.Credential.Scopes)
	}
	if merged.Credential.AudienceUnrestricted || !slices.Equal(merged.Credential.Audience, []string{"orders"}) {
		t.Fatalf("audience = %#v", merged.Credential.Audience)
	}
	if !merged.Credential.ExpiresAt.Equal(early) {
		t.Fatalf("expires at = %v", merged.Credential.ExpiresAt)
	}
	if merged.Credential.Kind != "" {
		t.Fatalf("kind = %q, want empty for multiple credentials", merged.Credential.Kind)
	}
}

func TestMergeSecurityContextsPreservesEmptyBoundedScope(t *testing.T) {
	principal := Principal{Type: PrincipalUser, ID: "u1", TenantID: "t1"}
	merged := mergeSecurityContexts(
		SecurityContext{Principal: principal, Credential: CredentialContext{ScopeUnrestricted: false, Scopes: []string{"order:read"}}},
		SecurityContext{Principal: principal, Credential: CredentialContext{ScopeUnrestricted: false, Scopes: []string{"order:cancel"}}},
	)
	if merged.Credential.ScopeUnrestricted || len(merged.Credential.Scopes) != 0 {
		t.Fatalf("credential = %#v", merged.Credential)
	}
}

func TestMergeSecurityContextsKeepsOneSidedBoundary(t *testing.T) {
	principal := Principal{Type: PrincipalUser, ID: "u1", TenantID: "t1"}
	merged := mergeSecurityContexts(
		SecurityContext{Principal: principal, Credential: CredentialContext{ScopeUnrestricted: true, AudienceUnrestricted: true}},
		SecurityContext{Principal: principal, Credential: CredentialContext{AudienceUnrestricted: false, Audience: []string{"orders"}}},
	)
	if merged.Credential.AudienceUnrestricted || !slices.Equal(merged.Credential.Audience, []string{"orders"}) {
		t.Fatalf("credential = %#v", merged.Credential)
	}
}
