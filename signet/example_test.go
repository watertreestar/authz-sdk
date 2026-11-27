package signet_test

import (
	"context"
	"fmt"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	authorization "github.com/watertreestar/authz-sdk/authz"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/signet"
	"github.com/watertreestar/authz-sdk/tenant"
)

// illustrativeGate is only for this executable example. A production host must
// inject its real SecurityAuthorizer (including credential scope and audience).
type illustrativeGate struct{}

func (illustrativeGate) AuthorizeSecurity(_ context.Context, s authn.SecurityContext, action string, r resource.Resource) (authorization.Decision, error) {
	if s.Principal.ID == "alice" && s.Principal.TenantID == r.TenantID && action == "iam:assign_role" {
		return authorization.Decision{Effect: authorization.EffectAllow}, nil
	}
	return authorization.Deny("not a role administrator", "example"), nil
}
func ExampleManager() {
	ctx := context.Background()
	registry := core.NewRegistry()
	_ = registry.RegisterCapability(core.Capability{Code: "docs", Name: "文档"})
	_ = registry.RegisterPermission(core.Permission{Code: "doc:read", Name: "查看", Capability: "docs"})
	manager, _ := signet.New(registry, illustrativeGate{}, signet.Protection{Roles: []string{"owner"}})
	state := tenant.State{Version: 1, Tenants: []tenant.Tenant{{ID: "acme", Name: "Acme", Status: tenant.StatusActive}}, Roles: []tenant.Role{{ID: "reader", TenantID: "acme", Name: "查看者", Policies: []tenant.Policy{{Permission: "doc:read", Effect: tenant.EffectAllow}}}}}
	// Loaded by host, not decoded from the caller's request.
	authority := signet.Authority{ID: "product-admin", Version: 1, TenantID: "acme", Actor: signet.Subject{Type: "user", ID: "alice"}, ExpiresAt: time.Now().Add(time.Minute), Operations: []signet.Operation{signet.AssignRole}, Subjects: []signet.Subject{{Type: "user", ID: "bob"}}, AssignableRoles: []string{"reader"}, GrantablePermissions: []string{"doc:read"}, ProjectIDs: []string{""}, AppIDs: []string{""}}
	security := authn.SecurityContext{Principal: authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "acme"}, Credential: authn.CredentialContext{ScopeUnrestricted: true, AudienceUnrestricted: true}}
	plan, err := manager.Prepare(ctx, security, state, authority, signet.Change{Operation: signet.AssignRole, Assignment: tenant.RoleAssignment{TenantID: "acme", SubjectType: "user", SubjectID: "bob", RoleID: "reader"}})
	if err != nil {
		panic(err)
	}
	// In a real host: reload latest state/authority and Apply inside the commit
	// transaction, then CAS both versions and persist events + audit atomically.
	result, err := manager.Apply(ctx, security, state, authority, plan)
	if err != nil {
		panic(err)
	}
	fmt.Println(result.State.Assignments[0].SubjectID, result.State.Assignments[0].RoleID)
	// Output: bob reader
}
