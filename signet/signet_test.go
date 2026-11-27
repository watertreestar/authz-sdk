package signet

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	authorization "github.com/watertreestar/authz-sdk/authz"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/tenant"
)

type gate struct {
	deny       bool
	calls      int
	lastAction string
	lastTarget resource.Resource
}

func (g *gate) AuthorizeSecurity(_ context.Context, _ authn.SecurityContext, action string, target resource.Resource) (authorization.Decision, error) {
	g.calls++
	g.lastAction = action
	g.lastTarget = target
	if g.deny {
		return authorization.Deny("revoked", "test"), nil
	}
	return authorization.Decision{Effect: authorization.EffectAllow}, nil
}
func fixture(t *testing.T) (*Manager, *gate, tenant.State, Authority, authn.SecurityContext) {
	t.Helper()
	r := core.NewRegistry()
	if err := r.RegisterCapability(core.Capability{Code: "docs", Name: "Docs"}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []core.Permission{{Code: "doc:read", Name: "Read", Capability: "docs"}, {Code: "doc:edit", Name: "Edit", Capability: "docs", DependsOn: []string{"doc:read"}}} {
		if err := r.RegisterPermission(p); err != nil {
			t.Fatal(err)
		}
	}
	g := &gate{}
	m, err := New(r, g, Protection{})
	if err != nil {
		t.Fatal(err)
	}
	s := tenant.State{Version: 1, Tenants: []tenant.Tenant{{ID: "t", Name: "T", Status: tenant.StatusActive}}, Roles: []tenant.Role{{ID: "reader", TenantID: "t", Name: "Reader", Policies: []tenant.Policy{{Permission: "doc:read", Effect: tenant.EffectAllow}}}, {ID: "editor", TenantID: "t", Name: "Editor", ParentIDs: []string{"reader"}}}, Assignments: []tenant.RoleAssignment{{TenantID: "t", RoleID: "editor", SubjectType: "user", SubjectID: "bob"}}}
	a := Authority{ID: "a", Version: 1, TenantID: "t", Actor: Subject{"user", "alice"}, ExpiresAt: time.Now().Add(time.Hour), Operations: []Operation{PutRole, AssignRole, RevokeRole}, Subjects: []Subject{{"user", "bob"}, {"user", "carol"}}, EditableRoles: []string{"reader", "editor"}, AssignableRoles: []string{"reader", "editor"}, RevocableRoles: []string{"reader", "editor"}, GrantablePermissions: []string{"doc:read", "doc:edit"}, RevocablePermissions: []string{"doc:read", "doc:edit"}, ProjectIDs: []string{""}, AppIDs: []string{""}}
	security := authn.SecurityContext{Principal: authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "t"}, Credential: authn.CredentialContext{ScopeUnrestricted: true, AudienceUnrestricted: true}}
	return m, g, s, a, security
}
func TestPlanApplyAndOwnership(t *testing.T) {
	m, g, s, a, security := fixture(t)
	ctx := context.Background()
	role := s.Roles[0]
	role.Policies = []tenant.Policy{{Permission: "doc:edit", Effect: tenant.EffectAllow}}
	p, err := m.Prepare(ctx, security, s, a, Change{Operation: PutRole, Role: role})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Impact().Roles) != 2 || len(p.Impact().Subjects) != 1 {
		t.Fatalf("impact %+v", p.Impact())
	}
	// Plan owns request data and exposes defensive impact copies.
	role.Policies[0].Permission = "unknown"
	impact := p.Impact()
	impact.Roles[0] = "tampered"
	result, err := m.Apply(ctx, security, s, a, p)
	if err != nil {
		t.Fatal(err)
	}
	if result.State.Version != 2 || len(result.Events) != 1 || result.Audit.Actor != a.Actor || g.calls != 2 {
		t.Fatalf("result %+v", result)
	}
	if s.Roles[0].Policies[0].Permission != "doc:read" {
		t.Fatal("input mutated")
	}
	g.deny = true
	if _, err := m.Apply(ctx, security, s, a, p); !errors.Is(err, ErrDenied) {
		t.Fatalf("gate revoked: %v", err)
	}
	g.deny = false
	stale := s.Clone()
	stale.Version++
	if _, err := m.Apply(ctx, security, stale, a, p); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	changed := a
	changed.Version++
	if _, err := m.Apply(ctx, security, s, changed, p); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	// Even without version increment, changed snapshot contents invalidate plans.
	stale = s.Clone()
	stale.Assignments[0].SubjectID = "carol"
	if _, err := m.Apply(ctx, security, stale, a, p); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	m.now = func() time.Time { return a.ExpiresAt }
	if _, err := m.Apply(ctx, security, s, a, p); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
}
func TestManagementBoundaries(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Manager, *tenant.State, *Authority, *authn.SecurityContext, *Change)
		want   error
	}{
		{"dependency expansion", func(m *Manager, s *tenant.State, a *Authority, sc *authn.SecurityContext, c *Change) {
			s.Roles[0].Policies = nil
			a.GrantablePermissions = []string{"doc:edit"}
		}, ErrDenied},
		{"descendant role", func(m *Manager, s *tenant.State, a *Authority, sc *authn.SecurityContext, c *Change) {
			a.EditableRoles = []string{"reader"}
		}, ErrDenied},
		{"affected member", func(m *Manager, s *tenant.State, a *Authority, sc *authn.SecurityContext, c *Change) {
			a.Subjects = nil
		}, ErrDenied},
		{"self via inheritance", func(m *Manager, s *tenant.State, a *Authority, sc *authn.SecurityContext, c *Change) {
			s.Assignments[0].SubjectID = "alice"
			a.Subjects = append(a.Subjects, a.Actor)
		}, ErrDenied},
		{"protected descendant", func(m *Manager, s *tenant.State, a *Authority, sc *authn.SecurityContext, c *Change) {
			m.protection.Roles = []string{"editor"}
		}, ErrDenied},
		{"protected subject", func(m *Manager, s *tenant.State, a *Authority, sc *authn.SecurityContext, c *Change) {
			m.protection.Subjects = []Subject{{"user", "bob"}}
		}, ErrDenied},
		{"cross tenant", func(m *Manager, s *tenant.State, a *Authority, sc *authn.SecurityContext, c *Change) {
			c.Role.TenantID = "other"
		}, ErrDenied},
		{"revocation ceiling", func(m *Manager, s *tenant.State, a *Authority, sc *authn.SecurityContext, c *Change) {
			c.Role.Policies = nil
			a.RevocablePermissions = nil
		}, ErrDenied},
		{"deny removal", func(m *Manager, s *tenant.State, a *Authority, sc *authn.SecurityContext, c *Change) {
			s.Roles[0].Policies[0].Effect = tenant.EffectDeny
		}, ErrUnsupported},
		{"conditions", func(m *Manager, s *tenant.State, a *Authority, sc *authn.SecurityContext, c *Change) {
			c.Role.Policies[0].Conditions = []tenant.Condition{{Attribute: "resource.id", Operator: tenant.ConditionEqual, Values: []string{"x"}}}
		}, ErrUnsupported},
		{"wildcards", func(m *Manager, s *tenant.State, a *Authority, sc *authn.SecurityContext, c *Change) {
			c.Role.Policies[0].Permission = "doc:*"
		}, ErrUnsupported},
		{"modules", func(m *Manager, s *tenant.State, a *Authority, sc *authn.SecurityContext, c *Change) {
			s.Roles[0].Modules = []string{"module"}
		}, ErrUnsupported},
		{"delegated", func(m *Manager, s *tenant.State, a *Authority, sc *authn.SecurityContext, c *Change) {
			sc.Principal.Actor = &authn.Principal{ID: "worker"}
		}, ErrDenied},
		{"empty operations", func(m *Manager, s *tenant.State, a *Authority, sc *authn.SecurityContext, c *Change) {
			a.Operations = nil
		}, ErrDenied},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, _, s, a, sc := fixture(t)
			role := s.Clone().Roles[0]
			role.Policies = []tenant.Policy{{Permission: "doc:edit", Effect: tenant.EffectAllow}}
			c := Change{Operation: PutRole, Role: role}
			tc.mutate(m, &s, &a, &sc, &c)
			if _, err := m.Prepare(context.Background(), sc, s, a, c); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}
func TestAssignmentGrantRevokeAndMinimum(t *testing.T) {
	m, _, s, a, sc := fixture(t)
	ctx := context.Background()
	ass := tenant.RoleAssignment{TenantID: "t", RoleID: "reader", SubjectType: "user", SubjectID: "carol"}
	p, err := m.Prepare(ctx, sc, s, a, Change{Operation: AssignRole, Assignment: ass})
	if err != nil {
		t.Fatal(err)
	}
	result, err := m.Apply(ctx, sc, s, a, p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Prepare(ctx, sc, result.State, a, Change{Operation: AssignRole, Assignment: ass}); !errors.Is(err, ErrInvalid) {
		t.Fatal("existing assignment silently replaced", err)
	}
	p, err = m.Prepare(ctx, sc, result.State, a, Change{Operation: RevokeRole, Assignment: ass})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Apply(ctx, sc, result.State, a, p); err != nil {
		t.Fatal(err)
	}
	a.RevocableRoles = nil
	if _, err := m.Prepare(ctx, sc, result.State, a, Change{Operation: RevokeRole, Assignment: ass}); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	a.RevocableRoles = []string{"reader"}
	m.protection.MinimumAssignees = map[string]int{"reader": 1}
	if _, err := m.Prepare(ctx, sc, result.State, a, Change{Operation: RevokeRole, Assignment: ass}); !errors.Is(err, ErrDenied) {
		t.Fatal("minimum bypass", err)
	}
	a.ProjectIDs = nil
	if _, err := m.Prepare(ctx, sc, s, a, Change{Operation: AssignRole, Assignment: ass}); !errors.Is(err, ErrDenied) {
		t.Fatal("empty scope allowed", err)
	}
	a.ProjectIDs = []string{""}
	a.AppIDs = nil
	if _, err := m.Prepare(ctx, sc, s, a, Change{Operation: AssignRole, Assignment: ass}); !errors.Is(err, ErrDenied) {
		t.Fatal("empty app scope allowed", err)
	}
}

func TestAppIDManagementBoundaries(t *testing.T) {
	m, g, _, a, sc := fixture(t)
	ctx := context.Background()
	s := tenant.State{
		Version: 1,
		Tenants: []tenant.Tenant{{ID: "t", Name: "T", Status: tenant.StatusActive}},
		Roles: []tenant.Role{
			{ID: "tenant-reader", TenantID: "t", Name: "Tenant Reader", Policies: []tenant.Policy{{Permission: "doc:read", Effect: tenant.EffectAllow}}},
			{ID: "portal-reader", TenantID: "t", AppID: "portal", Name: "Portal Reader", Policies: []tenant.Policy{{Permission: "doc:read", Effect: tenant.EffectAllow}}},
			{ID: "admin-editor", TenantID: "t", AppID: "admin", Name: "Admin Editor", Policies: []tenant.Policy{{Permission: "doc:edit", Effect: tenant.EffectAllow}}},
		},
		Assignments: []tenant.RoleAssignment{
			{TenantID: "t", RoleID: "admin-editor", SubjectType: "user", SubjectID: "bob"},
		},
	}

	// Portal-only admin: even if role IDs appear in allowlists, AppIDs=["portal"] blocks admin and tenant-wide roles.
	portalAdmin := a
	portalAdmin.EditableRoles = []string{"tenant-reader", "portal-reader", "portal-new", "admin-editor"}
	portalAdmin.AssignableRoles = []string{"tenant-reader", "portal-reader", "admin-editor"}
	portalAdmin.RevocableRoles = []string{"tenant-reader", "portal-reader", "admin-editor"}
	portalAdmin.AppIDs = []string{"portal"}

	// Allowed: edit portal role, gate receives target.AppID == "portal".
	updatedPortal := s.Roles[1]
	updatedPortal.Policies = []tenant.Policy{{Permission: "doc:edit", Effect: tenant.EffectAllow}}
	plan, err := m.Prepare(ctx, sc, s, portalAdmin, Change{Operation: PutRole, Role: updatedPortal})
	if err != nil {
		t.Fatalf("portal PutRole failed: %v", err)
	}
	if g.lastTarget.Kind != "role" || g.lastTarget.AppID != "portal" {
		t.Fatalf("unexpected gate target on PutRole: %+v", g.lastTarget)
	}
	// Mutating AppIDs between Prepare and Apply invalidates the plan.
	changedAuth := portalAdmin
	changedAuth.AppIDs = []string{"portal", "admin"}
	if _, err := m.Apply(ctx, sc, s, changedAuth, plan); !errors.Is(err, ErrConflict) {
		t.Fatalf("AppIDs change did not invalidate plan: %v", err)
	}
	res, err := m.Apply(ctx, sc, s, portalAdmin, plan)
	if err != nil {
		t.Fatalf("portal PutRole Apply failed: %v", err)
	}

	// Allowed: assign and revoke portal role, gate receives target.AppID == "portal".
	portalAss := tenant.RoleAssignment{TenantID: "t", RoleID: "portal-reader", SubjectType: "user", SubjectID: "carol"}
	plan, err = m.Prepare(ctx, sc, res.State, portalAdmin, Change{Operation: AssignRole, Assignment: portalAss})
	if err != nil {
		t.Fatalf("portal AssignRole failed: %v", err)
	}
	if g.lastTarget.Kind != "role_assignment" || g.lastTarget.AppID != "portal" {
		t.Fatalf("unexpected gate target on AssignRole: %+v", g.lastTarget)
	}
	res, err = m.Apply(ctx, sc, res.State, portalAdmin, plan)
	if err != nil {
		t.Fatalf("portal AssignRole Apply failed: %v", err)
	}
	plan, err = m.Prepare(ctx, sc, res.State, portalAdmin, Change{Operation: RevokeRole, Assignment: portalAss})
	if err != nil {
		t.Fatalf("portal RevokeRole failed: %v", err)
	}
	if g.lastTarget.Kind != "role_assignment" || g.lastTarget.AppID != "portal" {
		t.Fatalf("unexpected gate target on RevokeRole: %+v", g.lastTarget)
	}

	// Denied: portal admin cannot edit, assign, or revoke admin role or tenant-wide role.
	deniedChanges := []struct {
		name   string
		auth   Authority
		change Change
	}{
		{"edit admin role", portalAdmin, Change{Operation: PutRole, Role: s.Roles[2]}},
		{"assign admin role", portalAdmin, Change{Operation: AssignRole, Assignment: tenant.RoleAssignment{TenantID: "t", RoleID: "admin-editor", SubjectType: "user", SubjectID: "carol"}}},
		{"revoke admin role", portalAdmin, Change{Operation: RevokeRole, Assignment: tenant.RoleAssignment{TenantID: "t", RoleID: "admin-editor", SubjectType: "user", SubjectID: "bob"}}},
		{"edit tenant-wide role", portalAdmin, Change{Operation: PutRole, Role: s.Roles[0]}},
		{"assign tenant-wide role", portalAdmin, Change{Operation: AssignRole, Assignment: tenant.RoleAssignment{TenantID: "t", RoleID: "tenant-reader", SubjectType: "user", SubjectID: "carol"}}},
		{"tamper admin role AppID to portal", portalAdmin, Change{Operation: PutRole, Role: tenant.Role{ID: "admin-editor", TenantID: "t", AppID: "portal", Name: "Hijacked", Policies: s.Roles[2].Policies}}},
		{"tamper portal role AppID to admin", portalAdmin, Change{Operation: PutRole, Role: tenant.Role{ID: "portal-reader", TenantID: "t", AppID: "admin", Name: "Tampered", Policies: s.Roles[1].Policies}}},
		{"tamper portal role AppID to empty", portalAdmin, Change{Operation: PutRole, Role: tenant.Role{ID: "portal-reader", TenantID: "t", AppID: "", Name: "Tampered", Policies: s.Roles[1].Policies}}},
		{"dual-app admin still cannot change existing role AppID", func() Authority {
			both := portalAdmin
			both.AppIDs = []string{"portal", "admin"}
			return both
		}(), Change{Operation: PutRole, Role: tenant.Role{ID: "portal-reader", TenantID: "t", AppID: "admin", Name: "Moved", Policies: s.Roles[1].Policies}}},
		{"wildcard AppIDs does not match portal", func() Authority {
			wild := portalAdmin
			wild.AppIDs = []string{"*"}
			return wild
		}(), Change{Operation: AssignRole, Assignment: portalAss}},
		{"empty AppIDs grants nothing", func() Authority {
			empty := portalAdmin
			empty.AppIDs = nil
			return empty
		}(), Change{Operation: AssignRole, Assignment: portalAss}},
		{"create role with wildcard AppID", func() Authority {
			wild := portalAdmin
			wild.AppIDs = []string{"*"}
			return wild
		}(), Change{Operation: PutRole, Role: tenant.Role{ID: "portal-new", TenantID: "t", AppID: "*", Name: "Wild"}}},
	}
	for _, tc := range deniedChanges {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := m.Prepare(ctx, sc, s, tc.auth, tc.change); !errors.Is(err, ErrDenied) {
				t.Fatalf("got err=%v, want ErrDenied", err)
			}
		})
	}

	// MinimumAssignees remains strictly enforced for app-scoped admin roles.
	adminAuth := portalAdmin
	adminAuth.AppIDs = []string{"admin"}
	m.protection.MinimumAssignees = map[string]int{"admin-editor": 1}
	if _, err := m.Prepare(ctx, sc, s, adminAuth, Change{
		Operation:  RevokeRole,
		Assignment: tenant.RoleAssignment{TenantID: "t", RoleID: "admin-editor", SubjectType: "user", SubjectID: "bob"},
	}); !errors.Is(err, ErrDenied) {
		t.Fatalf("MinimumAssignees bypass on app-scoped role: %v", err)
	}
}

func TestDeleteRoleBoundaries(t *testing.T) {
	ctx := context.Background()
	baseFixture := func(t *testing.T) (*Manager, *gate, tenant.State, Authority, authn.SecurityContext) {
		t.Helper()
		m, g, _, a, sc := fixture(t)
		s := tenant.State{
			Version: 1,
			Tenants: []tenant.Tenant{{ID: "t", Name: "T", Status: tenant.StatusActive}},
			Projects: []tenant.Project{
				{ID: "p1", TenantID: "t", Name: "P1", Status: tenant.StatusActive},
				{ID: "p2", TenantID: "t", Name: "P2", Status: tenant.StatusActive},
			},
			Roles: []tenant.Role{
				{ID: "portal-unused", TenantID: "t", AppID: "portal", Name: "Unused", Policies: []tenant.Policy{{Permission: "doc:edit", Effect: tenant.EffectAllow}}},
				{ID: "portal-parent", TenantID: "t", AppID: "portal", Name: "Parent", Policies: []tenant.Policy{{Permission: "doc:read", Effect: tenant.EffectAllow}}},
				{ID: "portal-child", TenantID: "t", AppID: "portal", Name: "Child", ParentIDs: []string{"portal-parent"}, Policies: []tenant.Policy{{Permission: "doc:edit", Effect: tenant.EffectAllow}}},
				{ID: "admin-role", TenantID: "t", AppID: "admin", Name: "Admin", Policies: []tenant.Policy{{Permission: "doc:read", Effect: tenant.EffectAllow}}},
			},
			Assignments: []tenant.RoleAssignment{
				{TenantID: "t", RoleID: "portal-child", SubjectType: "user", SubjectID: "bob"},
				{TenantID: "t", ProjectID: "p1", RoleID: "portal-child", SubjectType: "user", SubjectID: "carol"},
				{TenantID: "t", RoleID: "admin-role", SubjectType: "user", SubjectID: "bob"},
			},
		}
		a.Operations = []Operation{PutRole, AssignRole, RevokeRole, DeleteRole}
		a.EditableRoles = []string{"portal-unused", "portal-parent", "portal-child", "admin-role"}
		a.DeletableRoles = []string{"portal-unused", "portal-parent", "portal-child"}
		a.RevocableRoles = []string{"portal-unused", "portal-parent", "portal-child", "admin-role"}
		a.ProjectIDs = []string{"", "p1"}
		a.AppIDs = []string{"portal"}
		return m, g, s, a, sc
	}

	// 1. Delete an unassigned role cleanly (ForceDelete=false), verifying gate resource and Impact.
	t.Run("delete unassigned role", func(t *testing.T) {
		m, g, s, a, sc := baseFixture(t)
		plan, err := m.Prepare(ctx, sc, s, a, Change{
			Operation: DeleteRole,
			Role:      tenant.Role{TenantID: "t", ID: "portal-unused"},
		})
		if err != nil {
			t.Fatalf("Prepare failed: %v", err)
		}
		wantTarget := resource.Resource{Kind: "role", ID: "portal-unused", TenantID: "t", AppID: "portal"}
		if g.lastAction != "iam:delete_role" || g.lastTarget.Kind != wantTarget.Kind || g.lastTarget.ID != wantTarget.ID || g.lastTarget.TenantID != wantTarget.TenantID || g.lastTarget.AppID != wantTarget.AppID {
			t.Fatalf("unexpected gate call: action=%q target=%+v", g.lastAction, g.lastTarget)
		}
		impact := plan.Impact()
		if !reflect.DeepEqual(impact.Roles, []string{"portal-unused"}) || len(impact.Subjects) != 0 || len(impact.AddedPermissions) != 0 || !reflect.DeepEqual(impact.RemovedPermissions, []string{"doc:edit", "doc:read"}) {
			t.Fatalf("unexpected impact: %+v", impact)
		}
		res, err := m.Apply(ctx, sc, s, a, plan)
		if err != nil {
			t.Fatalf("Apply failed: %v", err)
		}
		if res.State.Version != 2 || len(res.State.Roles) != 3 || res.Audit.Action != DeleteRole {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	// 2. Delete an assigned role with ForceDelete=true, verifying atomic cleanup and Impact.
	t.Run("force delete assigned role", func(t *testing.T) {
		m, _, s, a, sc := baseFixture(t)
		plan, err := m.Prepare(ctx, sc, s, a, Change{
			Operation:   DeleteRole,
			Role:        tenant.Role{TenantID: "t", ID: "portal-child"},
			ForceDelete: true,
		})
		if err != nil {
			t.Fatalf("Prepare failed: %v", err)
		}
		impact := plan.Impact()
		wantSubjects := []Subject{{Type: "user", ID: "bob"}, {Type: "user", ID: "carol"}}
		if !reflect.DeepEqual(impact.Roles, []string{"portal-child"}) || !reflect.DeepEqual(impact.Subjects, wantSubjects) || !reflect.DeepEqual(impact.RemovedPermissions, []string{"doc:edit", "doc:read"}) {
			t.Fatalf("unexpected impact: %+v", impact)
		}
		res, err := m.Apply(ctx, sc, s, a, plan)
		if err != nil {
			t.Fatalf("Apply failed: %v", err)
		}
		if res.State.Version != 2 || len(res.State.Assignments) != 1 || res.State.Assignments[0].RoleID != "admin-role" {
			t.Fatalf("unexpected state after force delete: %+v", res.State)
		}
	})

	// 3. Enforce every security boundary on DeleteRole.
	cases := []struct {
		name   string
		mutate func(*Manager, *gate, *tenant.State, *Authority, *Change)
		want   error
	}{
		{"operation not allowed", func(m *Manager, g *gate, s *tenant.State, a *Authority, c *Change) {
			a.Operations = []Operation{PutRole, AssignRole, RevokeRole}
		}, ErrDenied},
		{"editable and revocable does not grant deletable", func(m *Manager, g *gate, s *tenant.State, a *Authority, c *Change) {
			a.DeletableRoles = nil
		}, ErrDenied},
		{"role app outside AppIDs", func(m *Manager, g *gate, s *tenant.State, a *Authority, c *Change) {
			a.DeletableRoles = append(a.DeletableRoles, "admin-role")
			c.Role = tenant.Role{TenantID: "t", ID: "admin-role"}
		}, ErrDenied},
		{"explicit role AppID mismatch", func(m *Manager, g *gate, s *tenant.State, a *Authority, c *Change) {
			c.Role = tenant.Role{TenantID: "t", ID: "portal-unused", AppID: "admin"}
		}, ErrDenied},
		{"gate denied", func(m *Manager, g *gate, s *tenant.State, a *Authority, c *Change) {
			g.deny = true
		}, ErrDenied},
		{"missing role", func(m *Manager, g *gate, s *tenant.State, a *Authority, c *Change) {
			c.Role = tenant.Role{TenantID: "t", ID: "missing"}
		}, ErrInvalid},
		{"parent role referenced by child force=false", func(m *Manager, g *gate, s *tenant.State, a *Authority, c *Change) {
			c.Role = tenant.Role{TenantID: "t", ID: "portal-parent"}
			c.ForceDelete = false
		}, tenant.ErrDependencyConflict},
		{"parent role referenced by child force=true", func(m *Manager, g *gate, s *tenant.State, a *Authority, c *Change) {
			c.Role = tenant.Role{TenantID: "t", ID: "portal-parent"}
			c.ForceDelete = true
		}, tenant.ErrDependencyConflict},
		{"assigned role rejected when force=false", func(m *Manager, g *gate, s *tenant.State, a *Authority, c *Change) {
			c.Role = tenant.Role{TenantID: "t", ID: "portal-child"}
			c.ForceDelete = false
		}, tenant.ErrConflict},
		{"protected role cannot be deleted", func(m *Manager, g *gate, s *tenant.State, a *Authority, c *Change) {
			m.protection.Roles = []string{"portal-unused"}
		}, ErrDenied},
		{"revocable permissions missing dependency", func(m *Manager, g *gate, s *tenant.State, a *Authority, c *Change) {
			a.RevocablePermissions = []string{"doc:edit"}
		}, ErrDenied},
		{"unsupported deny policy", func(m *Manager, g *gate, s *tenant.State, a *Authority, c *Change) {
			s.Roles[0].Policies[0].Effect = tenant.EffectDeny
		}, ErrUnsupported},
		{"unsupported module grant", func(m *Manager, g *gate, s *tenant.State, a *Authority, c *Change) {
			s.Roles[0].Modules = []string{"mod"}
		}, ErrUnsupported},
		{"unsupported condition", func(m *Manager, g *gate, s *tenant.State, a *Authority, c *Change) {
			s.Roles[0].Policies[0].Conditions = []tenant.Condition{{Attribute: "resource.id", Operator: tenant.ConditionEqual, Values: []string{"1"}}}
		}, ErrUnsupported},
		{"unsupported wildcard permission", func(m *Manager, g *gate, s *tenant.State, a *Authority, c *Change) {
			s.Roles[0].Policies[0].Permission = "doc:*"
		}, ErrUnsupported},
		{"force delete blocked by subject outside authority", func(m *Manager, g *gate, s *tenant.State, a *Authority, c *Change) {
			c.Role = tenant.Role{TenantID: "t", ID: "portal-child"}
			c.ForceDelete = true
			a.Subjects = []Subject{{Type: "user", ID: "bob"}}
		}, ErrDenied},
		{"force delete blocked by project outside authority", func(m *Manager, g *gate, s *tenant.State, a *Authority, c *Change) {
			c.Role = tenant.Role{TenantID: "t", ID: "portal-child"}
			c.ForceDelete = true
			a.ProjectIDs = []string{""}
		}, ErrDenied},
		{"force delete blocked by self modification", func(m *Manager, g *gate, s *tenant.State, a *Authority, c *Change) {
			c.Role = tenant.Role{TenantID: "t", ID: "portal-child"}
			c.ForceDelete = true
			s.Assignments[0].SubjectID = "alice"
			a.Subjects = append(a.Subjects, a.Actor)
		}, ErrDenied},
		{"force delete blocked by protected subject", func(m *Manager, g *gate, s *tenant.State, a *Authority, c *Change) {
			c.Role = tenant.Role{TenantID: "t", ID: "portal-child"}
			c.ForceDelete = true
			m.protection.Subjects = []Subject{{Type: "user", ID: "carol"}}
		}, ErrDenied},
		{"force delete blocked by minimum assignees", func(m *Manager, g *gate, s *tenant.State, a *Authority, c *Change) {
			c.Role = tenant.Role{TenantID: "t", ID: "portal-child"}
			c.ForceDelete = true
			m.protection.MinimumAssignees = map[string]int{"portal-child": 1}
		}, ErrDenied},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, g, s, a, sc := baseFixture(t)
			c := Change{Operation: DeleteRole, Role: tenant.Role{TenantID: "t", ID: "portal-unused"}}
			tc.mutate(m, g, &s, &a, &c)
			if _, err := m.Prepare(ctx, sc, s, a, c); !errors.Is(err, tc.want) {
				t.Fatalf("got err=%v, want %v", err, tc.want)
			}
		})
	}
}
