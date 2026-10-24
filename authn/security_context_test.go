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
			Kind: "session", ScopeBound: true, Scopes: []string{"order:read", "order:cancel"},
			AudienceBound: true, Audience: []string{"orders", "admin"}, ExpiresAt: late,
		},
	}
	right := SecurityContext{
		Principal: principal,
		Credential: CredentialContext{
			Kind: "api_key", ScopeBound: true, Scopes: []string{"order:read", "profile:read"},
			AudienceBound: true, Audience: []string{"orders"}, ExpiresAt: early,
		},
	}

	merged := mergeSecurityContexts(left, right)
	if !merged.Credential.ScopeBound || !slices.Equal(merged.Credential.Scopes, []string{"order:read"}) {
		t.Fatalf("scopes = %#v", merged.Credential.Scopes)
	}
	if !merged.Credential.AudienceBound || !slices.Equal(merged.Credential.Audience, []string{"orders"}) {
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
		SecurityContext{Principal: principal, Credential: CredentialContext{ScopeBound: true, Scopes: []string{"order:read"}}},
		SecurityContext{Principal: principal, Credential: CredentialContext{ScopeBound: true, Scopes: []string{"order:cancel"}}},
	)
	if !merged.Credential.ScopeBound || len(merged.Credential.Scopes) != 0 {
		t.Fatalf("credential = %#v", merged.Credential)
	}
}

func TestMergeSecurityContextsKeepsOneSidedBoundary(t *testing.T) {
	principal := Principal{Type: PrincipalUser, ID: "u1", TenantID: "t1"}
	merged := mergeSecurityContexts(
		SecurityContext{Principal: principal},
		SecurityContext{Principal: principal, Credential: CredentialContext{AudienceBound: true, Audience: []string{"orders"}}},
	)
	if !merged.Credential.AudienceBound || !slices.Equal(merged.Credential.Audience, []string{"orders"}) {
		t.Fatalf("credential = %#v", merged.Credential)
	}
}
