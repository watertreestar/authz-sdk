package delegation

import (
	"context"
	"errors"
	"testing"
	"time"

	core "authz-sdk"
	"authz-sdk/appreg"
)

func TestDelegationRunAsLifecycle(t *testing.T) {
	now := time.Date(2026, 10, 25, 10, 0, 0, 0, time.UTC)
	machine := NewMachine(func() time.Time { return now })
	actor := core.Subject{Type: core.SubjectService, ID: "support", TenantID: "t1"}
	subject := core.Subject{Type: core.SubjectUser, ID: "u1", TenantID: "t1"}
	grant := Grant{ID: "d1", TenantID: "t1", Mode: ModeRestricted, Actor: actor, Subject: subject, Scopes: []string{"order:read"}, Resources: ResourceSelector{ProjectIDs: []string{"p1"}}, ExpiresAt: now.Add(time.Hour), Approval: Approval{Required: true}, ReasonRequired: true}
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
	state, events, err = machine.BeginRunAs(state, session, []string{"order:read"}, core.Resource{TenantID: "t1", ProjectID: "p1"}, "support")
	if err != nil || len(events) != 1 {
		t.Fatal(err)
	}
	security := state.Sessions[0].SecurityContext(2)
	if security.Principal.Actor == nil || security.Credential.DelegationID != "d1" {
		t.Fatalf("security=%#v", security)
	}
	if _, err := Evaluate(state, "d1", actor, subject, "", []string{"order:write"}, core.Resource{ProjectID: "p1"}, now); !errors.Is(err, ErrScopeExceeded) {
		t.Fatalf("err=%v", err)
	}
	state, events, err = machine.Revoke(state, "d1", "admin")
	if err != nil || len(events) != 2 || state.Sessions[0].EndedAt.IsZero() {
		t.Fatal(err)
	}
}

func TestDelegationEndRunAsProjectionAndFailures(t *testing.T) {
	now := time.Now()
	actor := core.Subject{Type: core.SubjectService, ID: "svc", TenantID: "t"}
	subject := core.Subject{Type: core.SubjectUser, ID: "u", TenantID: "t"}
	legacy := appreg.Delegation{ID: "d", TenantID: "t", AppID: "app", SubjectID: "u", Audience: "api", Scopes: []string{"read"}, ExpiresAt: now.Add(time.Hour), ApprovedBy: "admin"}
	grant := FromApplicationDelegation(legacy, actor, subject)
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
	if _, err = Evaluate(state, "d", actor, subject, "other", []string{"read"}, core.Resource{}, now); !errors.Is(err, ErrDenied) {
		t.Fatalf("err=%v", err)
	}
	if _, err = Evaluate(state, "d", actor, subject, "api", []string{"read"}, core.Resource{ProjectID: "forbidden"}, now); err != nil {
		t.Fatalf("unbounded resource err=%v", err)
	}
	if _, err = NewValidator(nil, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err=%v", err)
	}
	if _, err = Evaluate(state, "missing", actor, subject, "", nil, core.Resource{}, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err=%v", err)
	}
	revoked := state.Clone()
	revoked.Grants[0].Status = StatusRevoked
	if _, err = Evaluate(revoked, "d", actor, subject, "", nil, core.Resource{}, now); !errors.Is(err, ErrDenied) {
		t.Fatalf("err=%v", err)
	}
	expired := state.Clone()
	expired.Grants[0].ExpiresAt = now
	if _, err = Evaluate(expired, "d", actor, subject, "", nil, core.Resource{}, now); !errors.Is(err, ErrExpired) {
		t.Fatalf("err=%v", err)
	}
	bounded := state.Clone()
	bounded.Grants[0].Resources.ProjectIDs = []string{"p1"}
	if _, err = Evaluate(bounded, "d", actor, subject, "", nil, core.Resource{ProjectID: "p2"}, now); !errors.Is(err, ErrResourceDenied) {
		t.Fatalf("err=%v", err)
	}
}
func TestDelegationValidator(t *testing.T) {
	now := time.Now()
	actor := core.Subject{Type: core.SubjectService, ID: "svc", TenantID: "t1"}
	subject := core.Subject{Type: core.SubjectUser, ID: "u", TenantID: "t1"}
	state := State{Grants: []Grant{{ID: "d", TenantID: "t1", Mode: ModeRestricted, Actor: actor, Subject: subject, Scopes: []string{"read"}, Status: StatusActive, StartsAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}}}
	validator, err := NewValidator(StateProviderFunc(func(context.Context, string) (State, error) { return state, nil }), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	approval, err := validator.ValidateDelegation(context.Background(), actor, subject, "", []string{"read"})
	if err != nil || approval.ID != "d" {
		t.Fatalf("approval=%#v err=%v", approval, err)
	}
	if err := validator.ValidateDelegationAccess(context.Background(), "d", actor, subject, "read", core.Resource{}); err != nil {
		t.Fatal(err)
	}
}
