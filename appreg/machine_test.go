package appreg

import (
	"errors"
	"reflect"
	"testing"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/tenant"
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
	state, _, err := machine.Register(original, App{ID: "analytics", ProviderTenantID: "platform", Name: "Analytics", RequestedScopes: []string{"report:read"}, AllowedAudiences: []string{"report-api"}}, "platform")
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

func TestInstallationStatusAndUninstall(t *testing.T) {
	now := time.Date(2026, 10, 10, 10, 0, 0, 0, time.UTC)
	registry := appRegistry(t)
	machine, _ := NewMachine(registry, WithClock(func() time.Time { return now }))
	state, _, err := machine.Register(State{}, App{ID: "analytics", ProviderTenantID: "platform", Name: "Analytics", RequestedScopes: []string{"report:read"}, AllowedAudiences: []string{"report-api"}, Published: true}, "platform")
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
	state, events, err := machine.Uninstall(state, "acme", "analytics", "admin")
	must(t, err)
	if len(events) != 1 || len(state.Installations) != 0 {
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
	state, _, err := machine.Register(State{}, App{ID: "a", ProviderTenantID: "provider", Name: "A", RequestedScopes: []string{"report:read"}, AllowedAudiences: []string{"api"}, Published: true}, "")
	must(t, err)
	tenantState := tenant.State{Tenants: []tenant.Tenant{{ID: "t", Name: "T", Status: tenant.StatusActive}}}
	if _, _, err := machine.Install(state, tenantState, Installation{TenantID: "t", AppID: "a", ServiceSubjectID: "svc", ApprovedScopes: []string{"unknown"}, Audiences: []string{"api"}}); !errors.Is(err, ErrScopeDenied) {
		t.Fatalf("scope validation error=%v", err)
	}
	if _, _, err := machine.SetInstallationStatus(state, "t", "a", tenant.StatusActive, ""); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("missing install error=%v", err)
	}
}

func TestAppGrantLifecycleAndProviderConsumerBoundary(t *testing.T) {
	now := time.Date(2026, 10, 28, 0, 0, 0, 0, time.UTC)
	machine, _ := NewMachine(appRegistry(t), WithClock(func() time.Time { return now }))
	state, _, err := machine.Register(State{}, App{ID: "shared", ProviderTenantID: "provider", Name: "Shared", RequestedScopes: []string{"report:read"}, AllowedAudiences: []string{"report-api"}, Published: true}, "provider-admin")
	must(t, err)
	request := AppGrant{ID: "g1", ProviderTenantID: "provider", ProviderAppID: "shared", ConsumerTenantID: "consumer", ConsumerAppID: "consumer-app", RequestedPermissions: []string{"report:read"}, RequestedAudiences: []string{"report-api"}, RequestedExpiresAt: now.Add(2 * time.Hour), RequestedBy: "consumer-admin"}
	state, _, err = machine.RequestAppGrant(state, request)
	must(t, err)
	state, _, err = machine.ApproveAppGrant(state, "g1", []string{"report:read"}, []string{"report-api"}, now.Add(time.Hour), "provider-admin")
	must(t, err)
	state, _, err = machine.ActivateAppGrant(state, "g1", "provider-admin")
	must(t, err)
	projected, err := ActiveAppGrant(state, "g1", now)
	must(t, err)
	if !projected.Enabled || projected.ProviderTenantID != "provider" || projected.ConsumerTenantID != "consumer" {
		t.Fatalf("grant=%+v", projected)
	}
	_, _, err = machine.RequestAppGrant(state, AppGrant{ID: "bad", ProviderTenantID: "other", ProviderAppID: "shared", ConsumerTenantID: "consumer", ConsumerAppID: "app", RequestedPermissions: []string{"report:read"}, RequestedAudiences: []string{"report-api"}, RequestedExpiresAt: now.Add(time.Hour)})
	if !errors.Is(err, ErrAppGrantDenied) {
		t.Fatalf("boundary err=%v", err)
	}
	state, _, err = machine.RevokeAppGrant(state, "g1", "provider-admin")
	must(t, err)
	if _, err = ActiveAppGrant(state, "g1", now); !errors.Is(err, ErrAppGrantDenied) {
		t.Fatalf("projection err=%v", err)
	}
}

func TestAppGrantExpiration(t *testing.T) {
	now := time.Date(2026, 10, 28, 0, 0, 0, 0, time.UTC)
	machine, _ := NewMachine(appRegistry(t), WithClock(func() time.Time { return now }))
	state, _, _ := machine.Register(State{}, App{ID: "shared", ProviderTenantID: "provider", Name: "Shared", RequestedScopes: []string{"report:read"}, AllowedAudiences: []string{"api"}, Published: true}, "a")
	state, _, _ = machine.RequestAppGrant(state, AppGrant{ID: "g", ProviderTenantID: "provider", ProviderAppID: "shared", ConsumerTenantID: "consumer", ConsumerAppID: "app", RequestedPermissions: []string{"report:read"}, RequestedAudiences: []string{"api"}, RequestedExpiresAt: now.Add(time.Hour)})
	state, _, _ = machine.ApproveAppGrant(state, "g", []string{"report:read"}, []string{"api"}, now.Add(time.Minute), "a")
	state, _, _ = machine.ActivateAppGrant(state, "g", "a")
	now = now.Add(2 * time.Minute)
	state, _, err := machine.ExpireAppGrant(state, "g", "a")
	if err != nil || state.AppGrants[0].Status != AppGrantExpired {
		t.Fatalf("state=%+v err=%v", state, err)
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
