package appreg

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	core "authz-sdk"
	"authz-sdk/tenant"
)

func TestApplicationLifecycleIsPureAndProjectsToCoreModels(t *testing.T) {
	now := time.Date(2026, 10, 10, 10, 0, 0, 0, time.UTC)
	registry := appRegistry(t)
	machine, err := NewMachine(registry, WithClock(func() time.Time { return now }))
	must(t, err)
	tenantState := tenant.State{
		Tenants:  []tenant.Tenant{{ID: "acme", Name: "ACME", Status: tenant.StatusActive}},
		Projects: []tenant.Project{{ID: "p1", TenantID: "acme", Name: "One", Status: tenant.StatusActive}},
	}

	original := State{}
	state, _, err := machine.Register(original, App{ID: "analytics", Name: "Analytics", RequestedScopes: []string{"report:read"}, AllowedAudiences: []string{"report-api"}}, "platform")
	must(t, err)
	if len(original.Apps) != 0 {
		t.Fatal("Register mutated input")
	}
	_, _, err = machine.Install(state, tenantState, Installation{TenantID: "acme", AppID: "analytics", ServiceSubjectID: "svc-analytics", ApprovedScopes: []string{"report:read"}, Audiences: []string{"report-api"}, Projects: []string{"p1"}})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("unpublished install error=%v", err)
	}
	state, _, err = machine.SetPublished(state, "analytics", true, "platform")
	must(t, err)
	state, events, err := machine.Install(state, tenantState, Installation{TenantID: "acme", AppID: "analytics", ServiceSubjectID: "svc-analytics", ApprovedScopes: []string{"report:read"}, Audiences: []string{"report-api"}, Projects: []string{"p1"}, InstalledBy: "admin"})
	must(t, err)
	if len(events) != 1 || events[0].Type != "app.installed" {
		t.Fatalf("events=%#v", events)
	}

	client, err := Client(state, "acme", "analytics")
	must(t, err)
	if !client.Enabled || client.ID != "svc-analytics" || !reflect.DeepEqual(client.GrantedScopes, []string{"report:read"}) {
		t.Fatalf("client=%#v", client)
	}
	role, assignments, err := AccessBindings(registry, state, "acme", "analytics")
	must(t, err)
	if role.TenantID != "acme" || len(role.Policies) != 1 || len(assignments) != 1 || assignments[0].ProjectID != "p1" {
		t.Fatalf("role=%#v assignments=%#v", role, assignments)
	}
}

func TestDelegationEvaluation(t *testing.T) {
	now := time.Date(2026, 10, 10, 10, 0, 0, 0, time.UTC)
	registry := appRegistry(t)
	machine, _ := NewMachine(registry, WithClock(func() time.Time { return now }))
	state, _, err := machine.Register(State{}, App{ID: "analytics", Name: "Analytics", RequestedScopes: []string{"report:read"}, AllowedAudiences: []string{"report-api"}, Published: true}, "platform")
	must(t, err)
	tenantState := tenant.State{Tenants: []tenant.Tenant{{ID: "acme", Name: "ACME", Status: tenant.StatusActive}}}
	state, _, err = machine.Install(state, tenantState, Installation{TenantID: "acme", AppID: "analytics", ServiceSubjectID: "svc-analytics", ApprovedScopes: []string{"report:read"}, Audiences: []string{"report-api"}, Status: tenant.StatusActive})
	must(t, err)
	state, _, err = machine.GrantDelegation(state, Delegation{ID: "d1", TenantID: "acme", AppID: "analytics", SubjectID: "alice", Audience: "report-api", Scopes: []string{"report:read"}, ExpiresAt: now.Add(time.Hour), ApprovedBy: "alice"})
	must(t, err)
	actor := core.Subject{Type: core.SubjectService, ID: "svc-analytics", TenantID: "acme", Attributes: map[string]string{"app_id": "analytics"}}
	subject := core.Subject{Type: core.SubjectUser, ID: "alice", TenantID: "acme"}
	approval, err := EvaluateDelegation(state, actor, subject, "report-api", []string{"report:read"}, now)
	must(t, err)
	if approval.ID != "d1" || !reflect.DeepEqual(approval.Scopes, []string{"report:read"}) {
		t.Fatalf("approval=%#v", approval)
	}
	_, err = EvaluateDelegation(state, actor, subject, "other", nil, now)
	if !errors.Is(err, core.ErrDelegationNotFound) {
		t.Fatalf("wrong audience error=%v", err)
	}
	_, err = EvaluateDelegation(state, actor, subject, "report-api", []string{"report:write"}, now)
	if !errors.Is(err, core.ErrDelegationScopeExceeded) {
		t.Fatalf("scope error=%v", err)
	}
	wrongActor := actor
	wrongActor.TenantID = "other"
	if _, err := EvaluateDelegation(state, wrongActor, subject, "report-api", nil, now); !errors.Is(err, core.ErrDelegationNotFound) {
		t.Fatalf("wrong actor error=%v", err)
	}

	validator, err := NewDelegationValidator(StateProviderFunc(func(context.Context, string) (State, error) { return state, nil }), func() time.Time { return now })
	must(t, err)
	approval, err = validator.ValidateDelegation(context.Background(), actor, subject, "report-api", []string{"report:read"})
	must(t, err)
	if approval.ID != "d1" {
		t.Fatalf("validator approval=%#v", approval)
	}
	if _, err := NewDelegationValidator(nil, nil); err == nil {
		t.Fatal("nil provider should fail")
	}
}

func TestInstallationStatusUninstallAndDelegationRevoke(t *testing.T) {
	now := time.Date(2026, 10, 10, 10, 0, 0, 0, time.UTC)
	registry := appRegistry(t)
	machine, _ := NewMachine(registry, WithClock(func() time.Time { return now }))
	state, _, err := machine.Register(State{}, App{ID: "analytics", Name: "Analytics", RequestedScopes: []string{"report:read"}, AllowedAudiences: []string{"report-api"}, Published: true}, "platform")
	must(t, err)
	tenantState := tenant.State{Tenants: []tenant.Tenant{{ID: "acme", Name: "ACME", Status: tenant.StatusActive}}}
	state, _, err = machine.Install(state, tenantState, Installation{TenantID: "acme", AppID: "analytics", ServiceSubjectID: "svc", ApprovedScopes: []string{"report:read"}, Audiences: []string{"report-api"}})
	must(t, err)
	state, _, err = machine.SetInstallationStatus(state, "acme", "analytics", tenant.StatusSuspended, "admin")
	must(t, err)
	client, err := Client(state, "acme", "analytics")
	must(t, err)
	if client.Enabled {
		t.Fatal("suspended installation projected an enabled client")
	}
	state, _, err = machine.SetInstallationStatus(state, "acme", "analytics", tenant.StatusActive, "admin")
	must(t, err)
	state, _, err = machine.GrantDelegation(state, Delegation{ID: "d1", TenantID: "acme", AppID: "analytics", SubjectID: "u1", Audience: "report-api", Scopes: []string{"report:read"}, ExpiresAt: now.Add(time.Hour)})
	must(t, err)
	state, events, err := machine.RevokeDelegation(state, "d1", "admin")
	must(t, err)
	if len(events) != 1 || len(state.Delegations) != 0 {
		t.Fatalf("delegation revoke state=%#v events=%#v", state, events)
	}
	state, _, err = machine.GrantDelegation(state, Delegation{ID: "d2", TenantID: "acme", AppID: "analytics", SubjectID: "u1", Audience: "report-api", Scopes: []string{"report:read"}, ExpiresAt: now.Add(time.Hour)})
	must(t, err)
	state, events, err = machine.Uninstall(state, "acme", "analytics", "admin")
	must(t, err)
	if len(events) != 1 || len(state.Installations) != 0 || len(state.Delegations) != 0 {
		t.Fatalf("uninstall state=%#v events=%#v", state, events)
	}
	if _, _, err := AccessBindings(nil, state, "acme", "analytics"); err == nil {
		t.Fatal("nil registry should fail")
	}
}

func TestApplicationValidationBranches(t *testing.T) {
	if _, err := NewMachine(nil); err == nil {
		t.Fatal("nil registry should fail")
	}
	machine, _ := NewMachine(appRegistry(t))
	if _, _, err := machine.Register(State{}, App{}, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid app error=%v", err)
	}
	state, _, err := machine.Register(State{}, App{ID: "a", Name: "A", RequestedScopes: []string{"report:read"}, AllowedAudiences: []string{"api"}, Published: true}, "")
	must(t, err)
	tenantState := tenant.State{Tenants: []tenant.Tenant{{ID: "t", Name: "T", Status: tenant.StatusActive}}}
	if _, _, err := machine.Install(state, tenantState, Installation{TenantID: "t", AppID: "a", ServiceSubjectID: "svc", ApprovedScopes: []string{"unknown"}, Audiences: []string{"api"}}); !errors.Is(err, ErrScopeDenied) {
		t.Fatalf("scope validation error=%v", err)
	}
	if _, _, err := machine.SetInstallationStatus(state, "t", "a", tenant.StatusActive, ""); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("missing install error=%v", err)
	}
}

func appRegistry(t *testing.T) *core.Registry {
	t.Helper()
	registry := core.NewRegistry()
	must(t, registry.RegisterCapability(core.Capability{Code: "report", Name: "Reports"}))
	must(t, registry.RegisterPermission(core.Permission{Code: "report:read", Name: "Read", Capability: "report"}))
	return registry
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
