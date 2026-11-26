package delegation

import (
	"context"
	"errors"
	resourcecore "github.com/watertreestar/authz-sdk/resource"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/authn"
)

func TestDelegationRunAsLifecycle(t *testing.T) {
	now := time.Date(2026, 10, 25, 10, 0, 0, 0, time.UTC)
	machine := NewMachine(func() time.Time { return now })
	actor := authn.Principal{Type: authn.PrincipalService, ID: "support", TenantID: "t1"}
	subject := authn.Principal{Type: authn.PrincipalUser, ID: "u1", TenantID: "t1"}
	grant := Grant{ID: "d1", TenantID: "t1", Mode: ModeRestricted, Actor: actor, Subject: subject, Scopes: []string{"order:read"}, Resources: resourcecore.Selector{ProjectIDs: []string{"p1"}}, ExpiresAt: now.Add(time.Hour), Approval: Approval{Required: true}, ReasonRequired: true}
	state, events, err := machine.RequestGrant(State{}, grant, "u1")
	if err != nil || len(events) != 1 || state.Grants[0].Status != StatusRequested {
		t.Fatal(err)
	}
	state, _, err = machine.Approve(state, "d1", "admin")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = machine.Activate(state, "d1", "admin")
	if err != nil {
		t.Fatal(err)
	}
	session := RunAsSession{ID: "rs1", ParentSessionID: "s1", DelegationID: "d1", Actor: actor, Subject: subject, Reason: "工单处理"}
	parent := ParentSessionSnapshot{ID: "s1", TenantID: "t1", Principal: authn.Principal{Type: authn.PrincipalService, ID: "support", TenantID: "t1"}, ExpiresAt: now.Add(30 * time.Minute)}
	state, events, err = machine.BeginRunAs(state, session, []string{"order:read"}, resourcecore.Resource{TenantID: "t1", ProjectID: "p1"}, "support", parent)
	if err != nil || len(events) != 1 {
		t.Fatal(err)
	}
	if want := now.Add(defaultRunAsMaxTTL); !state.Sessions[0].ExpiresAt.Equal(want) {
		t.Fatalf("expires_at=%v want=%v", state.Sessions[0].ExpiresAt, want)
	}
	security, err := state.Sessions[0].SecurityContextAt(now, 2)
	if err != nil {
		t.Fatal(err)
	}
	if security.Principal.Actor == nil || security.Credential.DelegationID != "d1" {
		t.Fatalf("security=%#v", security)
	}
	if _, err := Evaluate(state, "d1", actor, subject, "", []string{"order:write"}, resourcecore.Resource{ProjectID: "p1"}, now); !errors.Is(err, ErrScopeExceeded) {
		t.Fatalf("err=%v", err)
	}
	state, events, err = machine.Revoke(state, "d1", "admin")
	if err != nil || len(events) != 2 || state.Sessions[0].EndedAt.IsZero() {
		t.Fatal(err)
	}
}

func TestDelegationEndRunAsProjectionAndFailures(t *testing.T) {
	now := time.Now()
	actor := authn.Principal{Type: authn.PrincipalService, ID: "svc", TenantID: "t"}
	subject := authn.Principal{Type: authn.PrincipalUser, ID: "u", TenantID: "t"}
	grant := Grant{ID: "d", TenantID: "t", AppID: "app", Actor: actor, Subject: subject, Mode: ModeRestricted, Audiences: []string{"api"}, Scopes: []string{"read"}, ExpiresAt: now.Add(time.Hour), Approval: Approval{Required: true, ApprovedBy: "admin"}, Status: StatusActive}
	grant.StartsAt = now.Add(-time.Minute)
	state := State{Grants: []Grant{grant}, Sessions: []RunAsSession{{ID: "r", DelegationID: "d", TenantID: "t", Actor: actor, Subject: subject, StartedAt: now, ExpiresAt: grant.ExpiresAt}}}
	machine := NewMachine(nil)
	next, events, err := machine.EndRunAs(state, "r", "svc")
	if err != nil || len(events) != 1 || next.Sessions[0].EndedAt.IsZero() {
		t.Fatal(err)
	}
	if _, _, err = machine.EndRunAs(next, "r", "svc"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err=%v", err)
	}
	if _, _, err = machine.EndRunAs(state, "missing", "svc"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err=%v", err)
	}
	if _, err = Evaluate(state, "d", actor, subject, "other", []string{"read"}, resourcecore.Resource{}, now); !errors.Is(err, ErrDenied) {
		t.Fatalf("err=%v", err)
	}
	if _, err = Evaluate(state, "d", actor, subject, "api", []string{"read"}, resourcecore.Resource{ProjectID: "forbidden"}, now); err != nil {
		t.Fatalf("unbounded resource err=%v", err)
	}
	if _, err = NewValidator(nil, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err=%v", err)
	}
	if _, err = Evaluate(state, "missing", actor, subject, "", nil, resourcecore.Resource{}, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err=%v", err)
	}
	revoked := state.Clone()
	revoked.Grants[0].Status = StatusRevoked
	if _, err = Evaluate(revoked, "d", actor, subject, "", nil, resourcecore.Resource{}, now); !errors.Is(err, ErrDenied) {
		t.Fatalf("err=%v", err)
	}
	expired := state.Clone()
	expired.Grants[0].ExpiresAt = now
	if _, err = Evaluate(expired, "d", actor, subject, "", nil, resourcecore.Resource{}, now); !errors.Is(err, ErrExpired) {
		t.Fatalf("err=%v", err)
	}
	bounded := state.Clone()
	bounded.Grants[0].Resources.ProjectIDs = []string{"p1"}
	if _, err = Evaluate(bounded, "d", actor, subject, "", nil, resourcecore.Resource{ProjectID: "p2"}, now); !errors.Is(err, ErrResourceDenied) {
		t.Fatalf("err=%v", err)
	}
}

func TestRunAsRequiresValidParentAndCascadesParentRevocation(t *testing.T) {
	now := time.Date(2026, 10, 25, 10, 0, 0, 0, time.UTC)
	machine := NewMachine(func() time.Time { return now })
	actor := authn.Principal{Type: authn.PrincipalService, ID: "support", TenantID: "t1"}
	subject := authn.Principal{Type: authn.PrincipalUser, ID: "u1", TenantID: "t1"}
	state := State{Grants: []Grant{{ID: "d1", TenantID: "t1", Mode: ModeRestricted, Actor: actor, Subject: subject, Scopes: []string{"read"}, StartsAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour), Status: StatusActive}}}
	session := RunAsSession{ID: "r1", ParentSessionID: "s1", DelegationID: "d1", Actor: actor, Subject: subject}
	parent := ParentSessionSnapshot{ID: "s1", TenantID: "t1", Principal: authn.Principal{Type: authn.PrincipalService, ID: "support", TenantID: "t1"}, ExpiresAt: now.Add(10 * time.Minute)}

	if _, events, err := machine.BeginRunAs(state, session, nil, resourcecore.Resource{}, "support"); !errors.Is(err, ErrInvalid) || len(events) != 1 || events[0].Outcome != "denied" {
		t.Fatalf("events=%#v err=%v", events, err)
	}
	wrong := parent
	wrong.Principal.ID = "other"
	if _, _, err := machine.BeginRunAs(state, session, nil, resourcecore.Resource{}, "support", wrong); !errors.Is(err, ErrDenied) {
		t.Fatalf("err=%v", err)
	}
	state, _, err := machine.BeginRunAs(state, session, nil, resourcecore.Resource{}, "support", parent)
	if err != nil || !state.Sessions[0].ExpiresAt.Equal(parent.ExpiresAt) {
		t.Fatalf("state=%#v err=%v", state, err)
	}
	state, events, err := machine.EndRunAsByParentSession(state, "s1", "system")
	if err != nil || len(events) != 1 || state.Sessions[0].EndedAt.IsZero() {
		t.Fatalf("state=%#v events=%#v err=%v", state, events, err)
	}
	if _, err := state.Sessions[0].SecurityContextAt(now, 2); !errors.Is(err, ErrDenied) {
		t.Fatalf("projection err=%v", err)
	}
}

func TestImpersonationGrantRequiresApprovalAndStrongFreshAuthentication(t *testing.T) {
	now := time.Now()
	machine := NewMachine(func() time.Time { return now })
	actor := authn.Principal{Type: authn.PrincipalService, ID: "admin", TenantID: "t"}
	subject := authn.Principal{Type: authn.PrincipalUser, ID: "u", TenantID: "t"}
	grant := Grant{ID: "d", TenantID: "t", Mode: ModeImpersonation, Actor: actor, Subject: subject, Scopes: []string{"read"}, ExpiresAt: now.Add(time.Hour)}
	if _, _, err := machine.RequestGrant(State{}, grant, "admin"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err=%v", err)
	}
	grant.Approval.Required = true
	grant.RequireMFA = true
	grant.MinimumAssurance = 2
	grant.MaximumAuthenticationAge = 5 * time.Minute
	if _, _, err := machine.RequestGrant(State{}, grant, "admin"); err != nil {
		t.Fatal(err)
	}
}

func TestDelegationValidator(t *testing.T) {
	now := time.Now()
	actor := authn.Principal{Type: authn.PrincipalService, ID: "svc", TenantID: "t1"}
	subject := authn.Principal{Type: authn.PrincipalUser, ID: "u", TenantID: "t1"}
	state := State{Grants: []Grant{{ID: "d", TenantID: "t1", Mode: ModeRestricted, Actor: actor, Subject: subject, Scopes: []string{"read"}, Status: StatusActive, StartsAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}}}
	validator, err := NewValidator(StateProviderFunc(func(context.Context, string) (State, error) { return state, nil }), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	approval, err := validator.ValidateDelegation(context.Background(), actor, subject, "", []string{"read"})
	if err != nil || approval.ID != "d" {
		t.Fatalf("approval=%#v err=%v", approval, err)
	}
	if _, err := validator.EvaluateDelegationAccess(context.Background(), "d", actor, subject, "read", resourcecore.Resource{}); err != nil {
		t.Fatal(err)
	}
}
