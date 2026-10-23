package ladonauthz

import (
	"context"
	"testing"

	legacyauthz "authz-sdk"
	"authz-sdk/authn"
	authorization "authz-sdk/authz"
	"authz-sdk/grant"
	"authz-sdk/resource"

	"github.com/ory/ladon"
	ladonmemory "github.com/ory/ladon/manager/memory"
)

func TestAuthorizerAllowsGrantAndPolicy(t *testing.T) {
	ctx := context.Background()
	registry, grants, manager, authorizer := setup(t)
	principal := authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "t1"}
	target := resource.Resource{TenantID: "t1", AppID: "orders", Kind: "order", ID: "42"}

	must(t, grants.GrantSubject(ctx, grant.SubjectGrant{TenantID: "t1", SubjectType: "user", SubjectID: "alice", Permission: "order:cancel"}))
	must(t, manager.Create(ctx, NewTenantPolicy(
		"allow-cancel", "t1", SubjectKey(principal), "order:cancel", target.URI(), ladon.AllowAccess,
	)))

	decision, err := authorizer.Authorize(ctx, principal, "order:cancel", target)
	must(t, err)
	if decision.Effect != authorization.EffectAllow {
		t.Fatalf("decision = %#v", decision)
	}

	permissions, err := grants.EffectivePermissions(ctx, "t1", "user", "alice", registry)
	must(t, err)
	if len(permissions) != 2 || permissions[0] != "order:cancel" || permissions[1] != "order:read" {
		t.Fatalf("permissions = %v", permissions)
	}
}

func TestAuthorizerExplicitDenyWins(t *testing.T) {
	ctx := context.Background()
	_, grants, manager, authorizer := setup(t)
	principal := authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "t1"}
	target := resource.Resource{TenantID: "t1", Kind: "order", ID: "42"}
	must(t, grants.GrantSubject(ctx, grant.SubjectGrant{TenantID: "t1", SubjectType: "user", SubjectID: "alice", Permission: "order:read"}))
	must(t, manager.Create(ctx, NewTenantPolicy("allow", "t1", SubjectKey(principal), "order:read", target.URI(), ladon.AllowAccess)))
	must(t, manager.Create(ctx, NewTenantPolicy("deny", "t1", SubjectKey(principal), "order:read", target.URI(), ladon.DenyAccess)))

	decision, err := authorizer.Authorize(ctx, principal, "order:read", target)
	must(t, err)
	if decision.Effect != authorization.EffectDeny || decision.Reason != "explicit deny policy matched" {
		t.Fatalf("decision = %#v", decision)
	}
}

func TestAuthorizerDeniesTenantBoundaryAndMissingGrant(t *testing.T) {
	ctx := context.Background()
	_, _, _, authorizer := setup(t)
	principal := authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "t1"}

	decision, err := authorizer.Authorize(ctx, principal, "order:read", resource.Resource{TenantID: "t2", Kind: "order", ID: "42"})
	must(t, err)
	if decision.Source != "tenant" || decision.Effect != authorization.EffectDeny {
		t.Fatalf("decision = %#v", decision)
	}

	decision, err = authorizer.Authorize(ctx, principal, "order:read", resource.Resource{TenantID: "t1", Kind: "order", ID: "42"})
	must(t, err)
	if decision.Source != "grant" || decision.Effect != authorization.EffectDeny {
		t.Fatalf("decision = %#v", decision)
	}
}

func TestLegacyAdapter(t *testing.T) {
	ctx := context.Background()
	_, grants, manager, authorizer := setup(t)
	subject := legacyauthz.Subject{Type: legacyauthz.SubjectUser, ID: "alice", TenantID: "t1"}
	target := legacyauthz.Resource{Type: "order", ID: "42"}
	principal := legacyauthz.SubjectToPrincipal(subject)
	resourceTarget := resource.Resource{TenantID: "t1", Kind: "order", ID: "42"}
	must(t, grants.GrantSubject(ctx, grant.SubjectGrant{TenantID: "t1", SubjectType: "user", SubjectID: "alice", Permission: "order:read"}))
	must(t, manager.Create(ctx, NewTenantPolicy("allow", "t1", SubjectKey(principal), "order:read", resourceTarget.URI(), ladon.AllowAccess)))

	decision, err := (LegacyAdapter{Authorizer: authorizer}).Authorize(ctx, subject, "order:read", target)
	must(t, err)
	if !decision.Allowed {
		t.Fatalf("decision = %#v", decision)
	}
}

func setup(t *testing.T) (*legacyauthz.Registry, *grant.MemoryStore, *ladonmemory.MemoryManager, *Authorizer) {
	t.Helper()
	registry := legacyauthz.NewRegistry()
	must(t, registry.RegisterCapability(legacyauthz.Capability{Code: "order.manage", Name: "Order"}))
	must(t, registry.RegisterPermission(legacyauthz.Permission{Code: "order:read", Name: "Read", Capability: "order.manage"}))
	must(t, registry.RegisterPermission(legacyauthz.Permission{Code: "order:cancel", Name: "Cancel", Capability: "order.manage", DependsOn: []string{"order:read"}}))
	grants := grant.NewMemoryStore()
	manager := ladonmemory.NewMemoryManager()
	engine := &ladon.Ladon{Manager: manager}
	authorizer, err := New(engine, grants, registry)
	must(t, err)
	return registry, grants, manager, authorizer
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
