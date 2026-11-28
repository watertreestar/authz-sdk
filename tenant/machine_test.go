package tenant

import (
	"errors"
	"reflect"
	"testing"
	"time"

	core "github.com/watertreestar/authz-sdk"
)

func TestMachineTransitionsAreAtomicAndDependencySafe(t *testing.T) {
	now := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)
	registry := testRegistry(t)
	machine, err := NewMachine(registry, WithClock(func() time.Time { return now }))
	must(t, err)

	original := State{}
	state, events, err := machine.CreateTenant(original, Tenant{ID: "acme", Name: "ACME"}, "platform")
	must(t, err)
	if len(original.Tenants) != 0 || original.Version != 0 {
		t.Fatal("CreateTenant mutated its input")
	}
	if len(events) != 1 || events[0].Type != "tenant.created" || state.Version != 1 {
		t.Fatalf("events=%#v state=%#v", events, state)
	}

	beforeFailure := state.Clone()
	failed, _, err := machine.EntitleModule(state, "acme", "missing", "platform")
	if !errors.Is(err, core.ErrUnknownModule) || !reflect.DeepEqual(failed, state) || !reflect.DeepEqual(state, beforeFailure) {
		t.Fatalf("failed transition changed state: err=%v", err)
	}

	state, _, err = machine.EntitleModule(state, "acme", "reporting", "platform")
	must(t, err)
	if got, want := state.Tenants[0].EntitledModules, []string{"base", "reporting"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("entitlements=%v, want %v", got, want)
	}
	state, _, err = machine.CreateProject(state, Project{ID: "p1", TenantID: "acme", Name: "Project 1"}, "admin")
	must(t, err)
	state, _, err = machine.PutRole(state, Role{ID: "analyst", TenantID: "acme", Name: "Analyst", Modules: []string{"reporting"}}, "admin")
	must(t, err)
	if got, want := state.Roles[0].Modules, []string{"base", "reporting"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("role modules=%v, want %v", got, want)
	}
	unchanged := state.Clone()
	failed, _, err = machine.RevokeRoleModule(state, "acme", "analyst", "base", false, "admin")
	if !errors.Is(err, ErrDependencyConflict) || !reflect.DeepEqual(failed, state) || !reflect.DeepEqual(state, unchanged) {
		t.Fatalf("unsafe revoke err=%v state=%#v", err, failed)
	}
	state, events, err = machine.RevokeRoleModule(state, "acme", "analyst", "base", true, "admin")
	must(t, err)
	if len(state.Roles[0].Modules) != 0 || !reflect.DeepEqual(events[0].Data["modules"], []string{"base", "reporting"}) {
		t.Fatalf("forced revoke state=%#v events=%#v", state.Roles[0], events)
	}
}

func TestMachineRejectsRoleCyclesAndCrossTenantAssignments(t *testing.T) {
	now := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)
	machine, err := NewMachine(testRegistry(t), WithClock(func() time.Time { return now }))
	must(t, err)
	state := State{}
	state, _, err = machine.CreateTenant(state, Tenant{ID: "a", Name: "A"}, "")
	must(t, err)
	state, _, err = machine.CreateTenant(state, Tenant{ID: "b", Name: "B"}, "")
	must(t, err)
	state, _, err = machine.PutRole(state, Role{ID: "parent", TenantID: "a", Name: "Parent"}, "")
	must(t, err)
	state, _, err = machine.PutRole(state, Role{ID: "child", TenantID: "a", Name: "Child", ParentIDs: []string{"parent"}}, "")
	must(t, err)
	_, _, err = machine.PutRole(state, Role{ID: "parent", TenantID: "a", Name: "Parent", ParentIDs: []string{"child"}}, "")
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("cycle error=%v", err)
	}
	_, _, err = machine.AssignRole(state, RoleAssignment{TenantID: "b", SubjectType: "user", SubjectID: "u1", RoleID: "child"}, "")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant assignment error=%v", err)
	}
}

func TestEntitlementRevocationRemovesOwnedFeatureGrants(t *testing.T) {
	now := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)
	machine, err := NewMachine(testRegistry(t), WithClock(func() time.Time { return now }))
	must(t, err)
	state := State{}
	state, _, err = machine.CreateTenant(state, Tenant{ID: "acme", Name: "ACME"}, "")
	must(t, err)
	state, _, err = machine.EntitleModule(state, "acme", "reporting", "")
	must(t, err)
	state, _, err = machine.PutRole(state, Role{ID: "custom", TenantID: "acme", Name: "Custom"}, "")
	must(t, err)
	state, _, err = machine.GrantRoleFeature(state, "acme", "custom", "report.export", "")
	must(t, err)
	if !contains(state.Roles[0].Features, "report.export") {
		t.Fatal("feature was not granted")
	}
	state, _, err = machine.RevokeEntitlement(state, "acme", "reporting", false, "")
	must(t, err)
	if contains(state.Roles[0].Features, "report.export") {
		t.Fatalf("revoked module feature remains: %#v", state.Roles[0])
	}
}

func TestMachineStatusGrantAndRevokeTransitions(t *testing.T) {
	now := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)
	machine, err := NewMachine(testRegistry(t), WithClock(func() time.Time { return now }))
	must(t, err)
	state := State{}
	state, _, err = machine.CreateTenant(state, Tenant{ID: "acme", Name: "ACME"}, "")
	must(t, err)
	state, _, err = machine.SetTenantStatus(state, "acme", StatusSuspended, "admin")
	must(t, err)
	state, _, err = machine.SetTenantStatus(state, "acme", StatusActive, "admin")
	must(t, err)
	state, _, err = machine.EntitleModule(state, "acme", "reporting", "")
	must(t, err)
	state, _, err = machine.CreateProject(state, Project{ID: "p1", TenantID: "acme", Name: "One"}, "")
	must(t, err)
	state, _, err = machine.SetProjectStatus(state, "acme", "p1", StatusSuspended, "admin")
	must(t, err)
	state, _, err = machine.SetProjectStatus(state, "acme", "p1", StatusActive, "admin")
	must(t, err)
	state, _, err = machine.PutRole(state, Role{ID: "module-role", TenantID: "acme", Name: "Module role"}, "")
	must(t, err)
	state, _, err = machine.GrantRoleModule(state, "acme", "module-role", "reporting", "")
	must(t, err)
	if !contains(state.Roles[0].Modules, "reporting") {
		t.Fatal("module grant missing")
	}
	state, _, err = machine.GrantRoleFeature(state, "acme", "module-role", "report.export", "")
	must(t, err)
	_, _, err = machine.RevokeRoleFeature(state, "acme", "module-role", "report.export", false, "")
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("module-owned feature revoke error=%v", err)
	}

	state, _, err = machine.PutRole(state, Role{ID: "feature-role", TenantID: "acme", Name: "Feature role"}, "")
	must(t, err)
	state, _, err = machine.GrantRoleFeature(state, "acme", "feature-role", "report.export", "")
	must(t, err)
	_, _, err = machine.RevokeRoleFeature(state, "acme", "feature-role", "report.view", false, "")
	if !errors.Is(err, ErrDependencyConflict) {
		t.Fatalf("feature dependency error=%v", err)
	}
	state, events, err := machine.RevokeRoleFeature(state, "acme", "feature-role", "report.view", true, "")
	must(t, err)
	if len(events) != 1 || len(state.Roles[state.roleIndex("acme", "feature-role")].Features) != 0 {
		t.Fatalf("feature revoke state=%#v events=%#v", state, events)
	}
	assignment := RoleAssignment{TenantID: "acme", ProjectID: "p1", SubjectType: "user", SubjectID: "u1", RoleID: "feature-role"}
	state, _, err = machine.AssignRole(state, assignment, "admin")
	must(t, err)
	state, events, err = machine.RevokeRole(state, assignment, "admin")
	must(t, err)
	if len(events) != 1 || len(state.Assignments) != 0 {
		t.Fatalf("role revoke state=%#v events=%#v", state, events)
	}
}

func TestMachineConstructorAndStatusValidation(t *testing.T) {
	if _, err := NewMachine(nil); err == nil {
		t.Fatal("nil registry should fail")
	}
	machine, _ := NewMachine(testRegistry(t))
	state, _, err := machine.CreateTenant(State{}, Tenant{ID: "acme", Name: "ACME"}, "")
	must(t, err)
	if _, _, err := machine.SetTenantStatus(state, "acme", Status("bad"), ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid tenant status error=%v", err)
	}
	if _, _, err := machine.SetProjectStatus(state, "acme", "missing", StatusActive, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing project error=%v", err)
	}
}

func TestMachineAppScopedRoleInheritanceBoundaries(t *testing.T) {
	now := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)
	machine, err := NewMachine(testRegistry(t), WithClock(func() time.Time { return now }))
	must(t, err)

	state := State{}
	state, _, err = machine.CreateTenant(state, Tenant{ID: "acme", Name: "ACME"}, "platform")
	must(t, err)
	state, _, err = machine.PutRole(state, Role{ID: "tenant-base", TenantID: "acme", Name: "Tenant Base"}, "admin")
	must(t, err)
	state, events, err := machine.PutRole(state, Role{ID: "admin-reader", TenantID: "acme", AppID: "admin-web", Name: "Admin Reader"}, "admin")
	must(t, err)
	if len(events) != 1 || !reflect.DeepEqual(events[0].Data["app_id"], []string{"admin-web"}) {
		t.Fatalf("unexpected put role events=%#v", events)
	}
	state, _, err = machine.PutRole(state, Role{ID: "admin-editor", TenantID: "acme", AppID: "admin-web", Name: "Admin Editor", ParentIDs: []string{"admin-reader"}}, "admin")
	must(t, err)
	state, _, err = machine.PutRole(state, Role{ID: "portal-viewer", TenantID: "acme", AppID: "portal-web", Name: "Portal Viewer"}, "admin")
	must(t, err)

	// Cross-app inheritance must be rejected in every direction.
	for _, tc := range []struct {
		name string
		role Role
	}{
		{"portal inherits admin", Role{ID: "portal-bad", TenantID: "acme", AppID: "portal-web", Name: "Bad", ParentIDs: []string{"admin-reader"}}},
		{"admin inherits tenant-wide", Role{ID: "admin-bad", TenantID: "acme", AppID: "admin-web", Name: "Bad", ParentIDs: []string{"tenant-base"}}},
		{"tenant-wide inherits admin", Role{ID: "tenant-bad", TenantID: "acme", Name: "Bad", ParentIDs: []string{"admin-reader"}}},
		{"wildcard app id", Role{ID: "wild-bad", TenantID: "acme", AppID: "*", Name: "Bad"}},
		{"changing parent app breaks child", Role{ID: "admin-reader", TenantID: "acme", AppID: "portal-web", Name: "Admin Reader"}},
		{"changing parent app to empty breaks child", Role{ID: "admin-reader", TenantID: "acme", AppID: "", Name: "Admin Reader"}},
		{"changing standalone role app to another app", Role{ID: "portal-viewer", TenantID: "acme", AppID: "admin-web", Name: "Portal Viewer"}},
		{"changing standalone role app to empty", Role{ID: "portal-viewer", TenantID: "acme", AppID: "", Name: "Portal Viewer"}},
		{"changing tenant-wide role app to non-empty", Role{ID: "tenant-base", TenantID: "acme", AppID: "portal-web", Name: "Tenant Base"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := state.Clone()
			if failed, _, err := machine.PutRole(state, tc.role, "admin"); !errors.Is(err, ErrInvalid) || !reflect.DeepEqual(failed, before) || !reflect.DeepEqual(state, before) {
				t.Fatalf("got err=%v, want ErrInvalid with unchanged state", err)
			}
		})
	}

	// Existing role with assignment (and no children) also cannot change AppID.
	assignedState, _, err := machine.AssignRole(state, RoleAssignment{TenantID: "acme", SubjectType: "user", SubjectID: "alice", RoleID: "portal-viewer"}, "admin")
	must(t, err)
	beforeAssigned := assignedState.Clone()
	if failed, _, err := machine.PutRole(assignedState, Role{ID: "portal-viewer", TenantID: "acme", AppID: "admin-web", Name: "Hijacked"}, "admin"); !errors.Is(err, ErrInvalid) || !reflect.DeepEqual(failed, beforeAssigned) {
		t.Fatalf("changing AppID of assigned role err=%v, want ErrInvalid", err)
	}

	// Backward-compatible AssignRole / RevokeRole inherit app scope from Role definition.
	ass := RoleAssignment{TenantID: "acme", SubjectType: "user", SubjectID: "alice", RoleID: "admin-editor"}
	state, events, err = machine.AssignRole(state, ass, "admin")
	must(t, err)
	if len(events) != 1 || !reflect.DeepEqual(events[0].Data["app_id"], []string{"admin-web"}) {
		t.Fatalf("unexpected assign events=%#v", events)
	}
	state, events, err = machine.RevokeRole(state, ass, "admin")
	must(t, err)
	if len(events) != 1 || !reflect.DeepEqual(events[0].Data["app_id"], []string{"admin-web"}) {
		t.Fatalf("unexpected revoke events=%#v", events)
	}
}

func TestMachineDeleteRole(t *testing.T) {
	now := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)
	machine, err := NewMachine(testRegistry(t), WithClock(func() time.Time { return now }))
	must(t, err)

	state := State{}
	state, _, err = machine.CreateTenant(state, Tenant{ID: "acme", Name: "ACME"}, "platform")
	must(t, err)
	state, _, err = machine.CreateProject(state, Project{ID: "p1", TenantID: "acme", Name: "P1"}, "admin")
	must(t, err)
	state, _, err = machine.PutRole(state, Role{ID: "parent", TenantID: "acme", AppID: "portal", Name: "Parent"}, "admin")
	must(t, err)
	state, _, err = machine.PutRole(state, Role{ID: "child", TenantID: "acme", AppID: "portal", Name: "Child", ParentIDs: []string{"parent"}}, "admin")
	must(t, err)
	state, _, err = machine.PutRole(state, Role{ID: "unused", TenantID: "acme", AppID: "portal", Name: "Unused"}, "admin")
	must(t, err)
	state, _, err = machine.PutRole(state, Role{ID: "keep", TenantID: "acme", AppID: "admin", Name: "Keep"}, "admin")
	must(t, err)
	state, _, err = machine.AssignRole(state, RoleAssignment{TenantID: "acme", SubjectType: "user", SubjectID: "alice", RoleID: "child"}, "admin")
	must(t, err)
	state, _, err = machine.AssignRole(state, RoleAssignment{TenantID: "acme", ProjectID: "p1", SubjectType: "user", SubjectID: "bob", RoleID: "child"}, "admin")
	must(t, err)
	state, _, err = machine.AssignRole(state, RoleAssignment{TenantID: "acme", SubjectType: "user", SubjectID: "alice", RoleID: "keep"}, "admin")
	must(t, err)

	// Invalid / missing targets fail without mutating state.
	before := state.Clone()
	if failed, _, err := machine.DeleteRole(state, "missing-tenant", "unused", false, "admin"); !errors.Is(err, ErrNotFound) || !reflect.DeepEqual(failed, state) {
		t.Fatalf("missing tenant err=%v", err)
	}
	if failed, _, err := machine.DeleteRole(state, "acme", "missing-role", false, "admin"); !errors.Is(err, ErrNotFound) || !reflect.DeepEqual(failed, state) {
		t.Fatalf("missing role err=%v", err)
	}

	// Deleting a role referenced by a child role is always rejected (force=false and force=true).
	for _, force := range []bool{false, true} {
		if failed, _, err := machine.DeleteRole(state, "acme", "parent", force, "admin"); !errors.Is(err, ErrDependencyConflict) || !reflect.DeepEqual(failed, state) {
			t.Fatalf("parent delete force=%v err=%v", force, err)
		}
	}

	// Deleting an assigned role fails with ErrConflict when force=false.
	if failed, _, err := machine.DeleteRole(state, "acme", "child", false, "admin"); !errors.Is(err, ErrConflict) || !reflect.DeepEqual(failed, state) {
		t.Fatalf("assigned delete force=false err=%v", err)
	}
	if !reflect.DeepEqual(state, before) {
		t.Fatal("failed DeleteRole mutated input state")
	}

	// Deleting an unassigned role succeeds with force=false and increments version once.
	prevVersion := state.Version
	next, events, err := machine.DeleteRole(state, "acme", "unused", false, "admin")
	must(t, err)
	if next.Version != prevVersion+1 || next.roleIndex("acme", "unused") >= 0 || state.roleIndex("acme", "unused") < 0 {
		t.Fatalf("unused delete failed: prevVersion=%d next=%+v", prevVersion, next)
	}
	if len(events) != 1 || events[0].Type != "role.deleted" || events[0].AggregateID != "unused" || !reflect.DeepEqual(events[0].Data["app_id"], []string{"portal"}) || len(events[0].Data["assignments_removed"]) != 0 {
		t.Fatalf("unexpected unused delete events=%#v", events)
	}

	// Deleting an assigned role with force=true atomically removes the role and all its assignments.
	prevVersion = next.Version
	next, events, err = machine.DeleteRole(next, "acme", "child", true, "admin")
	must(t, err)
	if next.Version != prevVersion+1 || next.roleIndex("acme", "child") >= 0 {
		t.Fatalf("force delete failed: next=%+v", next)
	}
	if len(next.Assignments) != 1 || next.Assignments[0].RoleID != "keep" {
		t.Fatalf("unexpected remaining assignments=%+v", next.Assignments)
	}
	if len(events) != 1 || events[0].Type != "role.deleted" || !reflect.DeepEqual(events[0].Data["app_id"], []string{"portal"}) || len(events[0].Data["assignments_removed"]) != 2 {
		t.Fatalf("unexpected force delete events=%#v", events)
	}

	// Once child is removed, parent can now be deleted cleanly.
	next, _, err = machine.DeleteRole(next, "acme", "parent", false, "admin")
	must(t, err)
	if next.roleIndex("acme", "parent") >= 0 {
		t.Fatalf("parent still present after child removal")
	}
}

func testRegistry(t *testing.T) *core.Registry {
	t.Helper()
	registry := core.NewRegistry()
	must(t, registry.RegisterCapability(core.Capability{Code: "report", Name: "Reports"}))
	must(t, registry.RegisterPermission(core.Permission{Code: "report:read", Name: "Read", Capability: "report"}))
	must(t, registry.RegisterPermission(core.Permission{Code: "report:export", Name: "Export", Capability: "report", DependsOn: []string{"report:read"}}))
	must(t, registry.RegisterPermission(core.Permission{Code: "report:admin", Name: "Admin", Capability: "report", DependsOn: []string{"report:read"}}))
	must(t, registry.RegisterModule(core.Module{Code: "base", Name: "Base"}))
	must(t, registry.RegisterModule(core.Module{Code: "reporting", Name: "Reporting", DependsOn: []string{"base"}}))
	must(t, registry.RegisterFeature(core.Feature{Code: "report.view", Name: "View", Module: "base", Permissions: []string{"report:read"}}))
	must(t, registry.RegisterFeature(core.Feature{Code: "report.export", Name: "Export", Module: "reporting", Permissions: []string{"report:export"}, DependsOn: []string{"report.view"}}))
	return registry
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
