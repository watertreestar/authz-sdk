package tenant

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	core "github.com/watertreestar/authz-sdk"
	authn "github.com/watertreestar/authz-sdk/authn"
	resourcecore "github.com/watertreestar/authz-sdk/resource"
)

func TestEvaluatorTenantProjectDenyAndABAC(t *testing.T) {
	now := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)
	registry := testRegistry(t)
	machine, err := NewMachine(registry, WithClock(func() time.Time { return now }))
	must(t, err)
	evaluator, err := NewEvaluator(registry, WithEvaluationClock(func() time.Time { return now }))
	must(t, err)
	state := buildEvaluationState(t, machine, now)

	allowed, err := evaluator.Authorize(state,
		authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "acme", Attributes: map[string]any{"department": "finance"}},
		"report:export", resourcecore.Resource{Kind: "report", ID: "r1", TenantID: "acme", ProjectID: "p1", Attributes: map[string]any{"region": "east"}})
	must(t, err)
	if !allowed.Allowed() {
		t.Fatalf("decision=%#v", allowed)
	}

	denied, err := evaluator.Authorize(state,
		authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "acme"},
		"report:export", resourcecore.Resource{Kind: "report", ID: "r1", TenantID: "acme", ProjectID: "p1", Attributes: map[string]any{"region": "blocked-1"}})
	must(t, err)
	if denied.Allowed() || denied.Source != "tenant.policy" {
		t.Fatalf("deny decision=%#v", denied)
	}

	abac, err := evaluator.Authorize(state,
		authn.Principal{Type: authn.PrincipalUser, ID: "bob", TenantID: "acme", Attributes: map[string]any{"department": "finance"}},
		"report:admin", resourcecore.Resource{Kind: "report", ID: "r1", TenantID: "acme", ProjectID: "p1"})
	must(t, err)
	if !abac.Allowed() {
		t.Fatalf("ABAC decision=%#v", abac)
	}

	wrongProject, err := evaluator.Authorize(state,
		authn.Principal{Type: authn.PrincipalUser, ID: "bob", TenantID: "acme", Attributes: map[string]any{"department": "finance"}},
		"report:admin", resourcecore.Resource{Kind: "report", ID: "r1", TenantID: "acme", ProjectID: "p2"})
	must(t, err)
	if wrongProject.Allowed() {
		t.Fatalf("project-scoped assignment leaked: %#v", wrongProject)
	}

	crossTenant, err := evaluator.Authorize(state, authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "acme"}, "report:read", resourcecore.Resource{Kind: "report", ID: "r1", TenantID: "other"})
	must(t, err)
	if crossTenant.Allowed() {
		t.Fatalf("cross-tenant decision=%#v", crossTenant)
	}
}

func TestEvaluatorExpiredAssignmentsAndActorIntersection(t *testing.T) {
	now := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)
	registry := testRegistry(t)
	machine, err := NewMachine(registry, WithClock(func() time.Time { return now }))
	must(t, err)
	evaluator, err := NewEvaluator(registry, WithEvaluationClock(func() time.Time { return now }))
	must(t, err)
	state := buildEvaluationState(t, machine, now)
	state, _, err = machine.AssignRole(state, RoleAssignment{TenantID: "acme", SubjectType: "user", SubjectID: "expired", RoleID: "analyst", ExpiresAt: now}, "admin")
	must(t, err)

	decision, err := evaluator.Authorize(state, authn.Principal{Type: authn.PrincipalUser, ID: "expired", TenantID: "acme"}, "report:read", resourcecore.Resource{Kind: "report", ID: "r1", TenantID: "acme", ProjectID: "p1"})
	must(t, err)
	if decision.Allowed() {
		t.Fatalf("expired assignment allowed: %#v", decision)
	}

	actor := &authn.Principal{Type: authn.PrincipalService, ID: "worker", TenantID: "acme"}
	delegated := authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "acme", Actor: actor}
	decision, err = evaluator.Authorize(state, delegated, "report:read", resourcecore.Resource{Kind: "report", ID: "r1", TenantID: "acme", ProjectID: "p1"})
	must(t, err)
	if decision.Allowed() || decision.Source != "tenant.actor" {
		t.Fatalf("ungranted actor decision=%#v", decision)
	}
	state, _, err = machine.AssignRole(state, RoleAssignment{TenantID: "acme", SubjectType: "service", SubjectID: "worker", RoleID: "analyst"}, "admin")
	must(t, err)
	decision, err = evaluator.Authorize(state, delegated, "report:read", resourcecore.Resource{Kind: "report", ID: "r1", TenantID: "acme", ProjectID: "p1"})
	must(t, err)
	if !decision.Allowed() || decision.Source != "tenant.intersection" {
		t.Fatalf("delegated decision=%#v", decision)
	}
}

func TestAuthorizerAdapterUsesProvidedSnapshot(t *testing.T) {
	now := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)
	registry := testRegistry(t)
	machine, _ := NewMachine(registry, WithClock(func() time.Time { return now }))
	evaluator, _ := NewEvaluator(registry, WithEvaluationClock(func() time.Time { return now }))
	state := buildEvaluationState(t, machine, now)
	authorizer, err := NewAuthorizer(evaluator, StateProviderFunc(func(context.Context, string) (State, error) { return state, nil }))
	must(t, err)
	decision, err := authorizer.Authorize(context.Background(), authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "acme"}, "report:read", resourcecore.Resource{Kind: "report", ID: "r1", ProjectID: "p1"})
	must(t, err)
	if !decision.Allowed() {
		t.Fatalf("decision=%#v", decision)
	}
}

func TestEvaluatorStatusAndConditionBranches(t *testing.T) {
	registry := testRegistry(t)
	if _, err := NewEvaluator(nil); err == nil {
		t.Fatal("nil registry should fail")
	}
	evaluator, _ := NewEvaluator(registry)
	if _, err := NewAuthorizer(nil, StateProviderFunc(func(context.Context, string) (State, error) { return State{}, nil })); err == nil {
		t.Fatal("nil evaluator should fail")
	}
	state := State{Tenants: []Tenant{{ID: "acme", Name: "ACME", Status: StatusSuspended}}}
	decision, err := evaluator.Authorize(state, authn.Principal{Type: authn.PrincipalUser, ID: "u1", TenantID: "acme"}, "report:read", resourcecore.Resource{Kind: "report", ID: "r1"})
	must(t, err)
	if decision.Allowed() || decision.Reason != "tenant is not active" {
		t.Fatalf("suspended tenant decision=%#v", decision)
	}

	attributes := map[string]string{"x": "alpha", "missing-check": "present"}
	tests := []struct {
		condition Condition
		want      bool
	}{
		{Condition{Attribute: "x", Operator: ConditionEqual, Values: []string{"alpha"}}, true},
		{Condition{Attribute: "x", Operator: ConditionNotEqual, Values: []string{"beta"}}, true},
		{Condition{Attribute: "x", Operator: ConditionIn, Values: []string{"alpha", "beta"}}, true},
		{Condition{Attribute: "x", Operator: ConditionNotIn, Values: []string{"beta"}}, true},
		{Condition{Attribute: "x", Operator: ConditionPrefix, Values: []string{"al"}}, true},
		{Condition{Attribute: "x", Operator: ConditionNotPrefix, Values: []string{"be"}}, true},
		{Condition{Attribute: "missing", Operator: ConditionNotEqual, Values: []string{"value"}}, true},
		{Condition{Attribute: "missing", Operator: ConditionEqual, Values: []string{"value"}}, false},
		{Condition{Attribute: "x", Operator: ConditionOperator("bad"), Values: []string{"alpha"}}, false},
	}
	for _, test := range tests {
		if got := conditionsMatch([]Condition{test.condition}, attributes); got != test.want {
			t.Fatalf("conditionsMatch(%#v) = %v, want %v", test.condition, got, test.want)
		}
	}
	if !permissionMatches("report:*", "report:read") || permissionMatches("order:*", "report:read") {
		t.Fatal("permission wildcard matching failed")
	}
	policies := []Policy{{Permission: "b", Effect: EffectAllow}, {Permission: "a", Effect: EffectDeny}, {Permission: "a", Effect: EffectAllow}}
	sortPolicies(policies)
	if policies[0].Effect != EffectDeny || policies[1].Permission != "a" {
		t.Fatalf("sorted policies=%#v", policies)
	}
}

func buildEvaluationState(t *testing.T, machine *Machine, now time.Time) State {
	t.Helper()
	state := State{}
	var err error
	state, _, err = machine.CreateTenant(state, Tenant{ID: "acme", Name: "ACME"}, "platform")
	must(t, err)
	state, _, err = machine.EntitleModule(state, "acme", "reporting", "platform")
	must(t, err)
	state, _, err = machine.CreateProject(state, Project{ID: "p1", TenantID: "acme", Name: "One"}, "admin")
	must(t, err)
	state, _, err = machine.CreateProject(state, Project{ID: "p2", TenantID: "acme", Name: "Two"}, "admin")
	must(t, err)
	state, _, err = machine.PutRole(state, Role{
		ID: "analyst", TenantID: "acme", Name: "Analyst", Modules: []string{"reporting"},
		Policies: []Policy{{Permission: "report:export", Effect: EffectDeny, Conditions: []Condition{{Attribute: "resource.region", Operator: ConditionPrefix, Values: []string{"blocked"}}}}},
	}, "admin")
	must(t, err)
	state, _, err = machine.PutRole(state, Role{
		ID: "project-admin", TenantID: "acme", Name: "Project admin",
		Policies: []Policy{{Permission: "report:admin", Effect: EffectAllow, Conditions: []Condition{{Attribute: "subject.department", Operator: ConditionEqual, Values: []string{"finance"}}}}},
	}, "admin")
	must(t, err)
	state, _, err = machine.AssignRole(state, RoleAssignment{TenantID: "acme", SubjectType: "user", SubjectID: "alice", RoleID: "analyst", GrantedAt: now}, "admin")
	must(t, err)
	state, _, err = machine.AssignRole(state, RoleAssignment{TenantID: "acme", ProjectID: "p1", SubjectType: "user", SubjectID: "bob", RoleID: "project-admin", GrantedAt: now}, "admin")
	must(t, err)
	return state
}

func TestEvaluatorAppIsolationAndEffectiveSubjectForApp(t *testing.T) {
	now := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)
	registry := testRegistry(t)
	must(t, registry.RegisterCapability(core.Capability{Code: "portal", Name: "Portal"}))
	must(t, registry.RegisterPermission(core.Permission{Code: "portal:view", Name: "Portal View", Capability: "portal"}))
	must(t, registry.RegisterPermission(core.Permission{Code: "portal:edit", Name: "Portal Edit", Capability: "portal", DependsOn: []string{"portal:view"}}))
	must(t, registry.RegisterCapability(core.Capability{Code: "profile", Name: "Profile"}))
	must(t, registry.RegisterPermission(core.Permission{Code: "profile:read", Name: "Profile Read", Capability: "profile"}))

	machine, err := NewMachine(registry, WithClock(func() time.Time { return now }))
	must(t, err)
	evaluator, err := NewEvaluator(registry, WithEvaluationClock(func() time.Time { return now }))
	must(t, err)

	state := State{}
	state, _, err = machine.CreateTenant(state, Tenant{ID: "acme", Name: "ACME"}, "platform")
	must(t, err)
	state, _, err = machine.PutRole(state, Role{
		ID: "tenant-member", TenantID: "acme", Name: "Tenant Member",
		Policies: []Policy{{Permission: "profile:read", Effect: EffectAllow}},
	}, "admin")
	must(t, err)
	state, _, err = machine.PutRole(state, Role{
		ID: "admin-operator", TenantID: "acme", AppID: "admin", Name: "Admin Operator",
		Policies: []Policy{
			{Permission: "report:export", Effect: EffectAllow},
			{Permission: "report:admin", Effect: EffectAllow, Conditions: []Condition{{Attribute: "subject.department", Operator: ConditionEqual, Values: []string{"ops"}}}},
		},
	}, "admin")
	must(t, err)
	state, _, err = machine.PutRole(state, Role{
		ID: "portal-editor", TenantID: "acme", AppID: "portal", Name: "Portal Editor",
		Policies: []Policy{{Permission: "portal:edit", Effect: EffectAllow}},
	}, "admin")
	must(t, err)
	state, _, err = machine.PutRole(state, Role{
		ID: "portal-deny-edit", TenantID: "acme", AppID: "portal", Name: "Portal Deny Edit",
		Policies: []Policy{{Permission: "portal:edit", Effect: EffectDeny}},
	}, "admin")
	must(t, err)

	// Alice has tenant-member, admin-operator (admin), and portal-editor (portal).
	for _, roleID := range []string{"tenant-member", "admin-operator", "portal-editor"} {
		state, _, err = machine.AssignRole(state, RoleAssignment{TenantID: "acme", SubjectType: "user", SubjectID: "alice", RoleID: roleID}, "admin")
		must(t, err)
	}
	alice := authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "acme"}

	// Portal request MUST NOT match admin role permissions (including expanded dependencies).
	for _, perm := range []string{"report:export", "report:read"} {
		d, err := evaluator.Authorize(state, alice, perm, resourcecore.Resource{Kind: "report", ID: "r1", TenantID: "acme", AppID: "portal"})
		must(t, err)
		if d.Allowed() {
			t.Fatalf("admin permission %s leaked into portal: %#v", perm, d)
		}
	}
	// Admin request MUST NOT match portal role permissions.
	d, err := evaluator.Authorize(state, alice, "portal:edit", resourcecore.Resource{Kind: "page", ID: "p1", TenantID: "acme", AppID: "admin"})
	must(t, err)
	if d.Allowed() {
		t.Fatalf("portal permission leaked into admin: %#v", d)
	}
	// Empty-app request MUST NOT match either admin or portal roles.
	for _, perm := range []string{"report:export", "portal:edit"} {
		d, err := evaluator.Authorize(state, alice, perm, resourcecore.Resource{Kind: "doc", ID: "d1", TenantID: "acme"})
		must(t, err)
		if d.Allowed() {
			t.Fatalf("app permission %s leaked into empty app request: %#v", perm, d)
		}
	}
	// Matching app requests succeed, including transitive dependencies of unconditional allow policies.
	for _, tc := range []struct {
		appID string
		perm  string
	}{
		{"admin", "report:export"},
		{"admin", "report:read"},
		{"portal", "portal:edit"},
		{"portal", "portal:view"},
		{"portal", "profile:read"},
		{"admin", "profile:read"},
		{"", "profile:read"},
	} {
		d, err := evaluator.Authorize(state, alice, tc.perm, resourcecore.Resource{Kind: "res", ID: "1", TenantID: "acme", AppID: tc.appID})
		must(t, err)
		if !d.Allowed() {
			t.Fatalf("expected allow for app=%q perm=%q, got %#v", tc.appID, tc.perm, d)
		}
	}

	// EffectiveSubject (appID == "") must ONLY aggregate tenant-wide roles.
	tenantEff, err := evaluator.EffectiveSubject(state, "acme", "", "user", "alice")
	must(t, err)
	if !reflect.DeepEqual(tenantEff.Roles, []string{"tenant-member"}) || !reflect.DeepEqual(tenantEff.Permissions, []string{"profile:read"}) {
		t.Fatalf("unexpected empty-app effective subject: %#v", tenantEff)
	}

	// EffectiveSubjectForApp("admin") expands report:export -> [report:export, report:read] and excludes conditional report:admin and portal roles.
	adminEff, err := evaluator.EffectiveSubjectForApp(state, "acme", "", "admin", "user", "alice")
	must(t, err)
	if adminEff.AppID != "admin" ||
		!reflect.DeepEqual(adminEff.Roles, []string{"admin-operator", "tenant-member"}) ||
		!reflect.DeepEqual(adminEff.Permissions, []string{"profile:read", "report:export", "report:read"}) {
		t.Fatalf("unexpected admin effective subject: %#v", adminEff)
	}

	// EffectiveSubjectForApp("portal") expands portal:edit -> [portal:edit, portal:view] and excludes admin roles.
	portalEff, err := evaluator.EffectiveSubjectForApp(state, "acme", "", "portal", "user", "alice")
	must(t, err)
	if portalEff.AppID != "portal" ||
		!reflect.DeepEqual(portalEff.Roles, []string{"portal-editor", "tenant-member"}) ||
		!reflect.DeepEqual(portalEff.Permissions, []string{"portal:edit", "portal:view", "profile:read"}) {
		t.Fatalf("unexpected portal effective subject: %#v", portalEff)
	}

	// EffectiveAppAccess accurately reports app entry role presence vs tenant-only fallback.
	portalAccess, err := evaluator.EffectiveAppAccess(state, "acme", "", "portal", "user", "alice")
	must(t, err)
	if !portalAccess.HasAppRole || !reflect.DeepEqual(portalAccess.AppRoles, []string{"portal-editor"}) || !reflect.DeepEqual(portalAccess.TenantRoles, []string{"tenant-member"}) {
		t.Fatalf("unexpected portal access: %#v", portalAccess)
	}
	mobileAccess, err := evaluator.EffectiveAppAccess(state, "acme", "", "mobile", "user", "alice")
	must(t, err)
	if mobileAccess.HasAppRole || len(mobileAccess.AppRoles) != 0 || !reflect.DeepEqual(mobileAccess.TenantRoles, []string{"tenant-member"}) || !reflect.DeepEqual(mobileAccess.Permissions, []string{"profile:read"}) {
		t.Fatalf("unexpected mobile access: %#v", mobileAccess)
	}
	if _, err := evaluator.EffectiveAppAccess(state, "acme", "", "", "user", "alice"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty appID in EffectiveAppAccess got %v, want ErrInvalid", err)
	}

	// Unconditional EffectDeny removes denied permission and prevents leaking its transitive dependencies.
	deniedState, _, err := machine.AssignRole(state, RoleAssignment{TenantID: "acme", SubjectType: "user", SubjectID: "alice", RoleID: "portal-deny-edit"}, "admin")
	must(t, err)
	portalDeniedEff, err := evaluator.EffectiveSubjectForApp(deniedState, "acme", "", "portal", "user", "alice")
	must(t, err)
	if !reflect.DeepEqual(portalDeniedEff.Permissions, []string{"profile:read"}) {
		t.Fatalf("unconditional deny not reflected in permissions: %#v", portalDeniedEff.Permissions)
	}

	// Corrupted hand-built state with cross-app inheritance must fail closed.
	corrupted := State{
		Tenants: []Tenant{{ID: "acme", Name: "ACME", Status: StatusActive}},
		Roles: []Role{
			{ID: "admin-parent", TenantID: "acme", AppID: "admin", Name: "Admin", Policies: []Policy{{Permission: "report:export", Effect: EffectAllow}}},
			{ID: "portal-child", TenantID: "acme", AppID: "portal", Name: "Portal", ParentIDs: []string{"admin-parent"}},
		},
		Assignments: []RoleAssignment{{TenantID: "acme", SubjectType: "user", SubjectID: "alice", RoleID: "portal-child"}},
	}
	if _, err := evaluator.EffectiveSubjectForApp(corrupted, "acme", "", "portal", "user", "alice"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("corrupted cross-app inheritance err=%v, want ErrInvalid", err)
	}
	if decision, err := evaluator.Authorize(corrupted, alice, "report:export", resourcecore.Resource{Kind: "report", ID: "r1", TenantID: "acme", AppID: "portal"}); !errors.Is(err, ErrInvalid) || decision.Allowed() {
		t.Fatalf("corrupted cross-app Authorize decision=%#v err=%v", decision, err)
	}
}

func TestEvaluatorUnconditionalDenyDoesNotLeakAllowDependencies(t *testing.T) {
	now := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)
	registry := core.NewRegistry()
	must(t, registry.RegisterCapability(core.Capability{Code: "orders", Name: "Orders"}))
	must(t, registry.RegisterPermission(core.Permission{Code: "order:read", Name: "Read", Capability: "orders"}))
	must(t, registry.RegisterPermission(core.Permission{Code: "order:cancel", Name: "Cancel", Capability: "orders", DependsOn: []string{"order:read"}}))

	machine, err := NewMachine(registry, WithClock(func() time.Time { return now }))
	must(t, err)
	evaluator, err := NewEvaluator(registry, WithEvaluationClock(func() time.Time { return now }))
	must(t, err)

	state := State{}
	state, _, err = machine.CreateTenant(state, Tenant{ID: "acme", Name: "ACME"}, "platform")
	must(t, err)
	state, _, err = machine.PutRole(state, Role{
		ID: "allow-cancel", TenantID: "acme", AppID: "portal", Name: "Allow Cancel",
		Policies: []Policy{{Permission: "order:cancel", Effect: EffectAllow}},
	}, "admin")
	must(t, err)
	state, _, err = machine.PutRole(state, Role{
		ID: "deny-cancel", TenantID: "acme", AppID: "portal", Name: "Deny Cancel",
		Policies: []Policy{{Permission: "order:cancel", Effect: EffectDeny}},
	}, "admin")
	must(t, err)
	state, _, err = machine.PutRole(state, Role{
		ID: "allow-read", TenantID: "acme", AppID: "portal", Name: "Allow Read",
		Policies: []Policy{{Permission: "order:read", Effect: EffectAllow}},
	}, "admin")
	must(t, err)

	// Subject holds Allow(order:cancel) and Deny(order:cancel): neither order:cancel nor its dependency order:read may leak.
	state, _, err = machine.AssignRole(state, RoleAssignment{TenantID: "acme", SubjectType: "user", SubjectID: "alice", RoleID: "allow-cancel"}, "admin")
	must(t, err)
	state, _, err = machine.AssignRole(state, RoleAssignment{TenantID: "acme", SubjectType: "user", SubjectID: "alice", RoleID: "deny-cancel"}, "admin")
	must(t, err)

	eff, err := evaluator.EffectiveSubjectForApp(state, "acme", "", "portal", "user", "alice")
	must(t, err)
	if len(eff.Permissions) != 0 {
		t.Fatalf("denied allow leaked dependencies into EffectiveSubjectForApp.Permissions: %v", eff.Permissions)
	}
	alice := authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "acme"}
	res := resourcecore.Resource{Kind: "order", ID: "o1", TenantID: "acme", AppID: "portal"}
	for _, perm := range []string{"order:cancel", "order:read"} {
		d, err := evaluator.Authorize(state, alice, perm, res)
		must(t, err)
		if d.Allowed() {
			t.Fatalf("permission %s unexpectedly allowed when order:cancel is unconditionally denied: %#v", perm, d)
		}
	}

	// If Role C explicitly grants Allow(order:read), order:read is allowed while order:cancel remains denied.
	state, _, err = machine.AssignRole(state, RoleAssignment{TenantID: "acme", SubjectType: "user", SubjectID: "alice", RoleID: "allow-read"}, "admin")
	must(t, err)
	eff, err = evaluator.EffectiveSubjectForApp(state, "acme", "", "portal", "user", "alice")
	must(t, err)
	if !reflect.DeepEqual(eff.Permissions, []string{"order:read"}) {
		t.Fatalf("expected only [order:read], got %v", eff.Permissions)
	}
	readDec, err := evaluator.Authorize(state, alice, "order:read", res)
	must(t, err)
	if !readDec.Allowed() {
		t.Fatalf("explicit Allow(order:read) should be allowed, got %#v", readDec)
	}
	cancelDec, err := evaluator.Authorize(state, alice, "order:cancel", res)
	must(t, err)
	if cancelDec.Allowed() {
		t.Fatalf("order:cancel must remain denied, got %#v", cancelDec)
	}
}
