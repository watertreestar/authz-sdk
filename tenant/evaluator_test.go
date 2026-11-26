package tenant

import (
	"context"
	authn "github.com/watertreestar/authz-sdk/authn"
	resourcecore "github.com/watertreestar/authz-sdk/resource"
	"testing"
	"time"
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
