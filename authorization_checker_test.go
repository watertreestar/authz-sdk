package authz

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	authorization "github.com/watertreestar/authz-sdk/authz"
	"github.com/watertreestar/authz-sdk/resource"
)

type checkerFunc func(context.Context, authn.SecurityContext, string, resource.Resource) (authorization.Decision, error)

func (f checkerFunc) AuthorizeSecurity(ctx context.Context, s authn.SecurityContext, p string, r resource.Resource) (authorization.Decision, error) {
	return f(ctx, s, p, r)
}
func checkerTarget() resource.Resource {
	return resource.Resource{TenantID: "t1", AppID: "orders", Kind: "order", ID: "42"}
}
func newChecker(t *testing.T, f checkerFunc) *AuthorizationChecker {
	t.Helper()
	c, err := NewAuthorizationChecker(AuthorizationCheckerConfig{Authorizer: f})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestComposedAuthorizationPreservesAndIntersectsConstraints(t *testing.T) {
	var calls []string
	event := audit.Event{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryAuthorization, Action: "test", Outcome: audit.OutcomeSuccess, At: time.Now()}
	decisions := map[string]authorization.Decision{
		"read":   {Effect: authorization.EffectModify, Constraints: []authorization.Constraint{authorization.FieldAllow("id", "name"), authorization.Limit(100)}, AuditEvents: []audit.Event{event}},
		"owned":  {Effect: authorization.EffectModify, Constraints: []authorization.Constraint{authorization.FieldAllow("name", "email"), authorization.Limit(10)}, AuditEvents: []audit.Event{event}},
		"admin":  authorization.Allow("admin", "test"),
		"denied": authorization.Deny("missing role", "test"),
	}
	c := newChecker(t, func(_ context.Context, _ authn.SecurityContext, p string, _ resource.Resource) (authorization.Decision, error) {
		calls = append(calls, p)
		return decisions[p], nil
	})
	s := securityForAuthorization(nil)
	d, err := c.Authorize(context.Background(), s, checkerTarget(), AllOf(PermissionCheck("read"), AnyOf(PermissionCheck("denied"), PermissionCheck("owned"), PermissionCheck("admin"))))
	if err != nil || d.Effect != authorization.EffectModify || !reflect.DeepEqual(calls, []string{"read", "denied", "owned"}) || len(d.AuditEvents) != 2 {
		t.Fatal(d, calls, err)
	}
	plan, err := d.EnforcementPlan()
	if err != nil || plan.Limit != 10 || !reflect.DeepEqual(plan.FieldAllow, []string{"name"}) {
		t.Fatal(plan, err)
	}
	calls = nil
	d, err = c.AuthorizeAny(context.Background(), s, checkerTarget(), "owned", "admin")
	if err != nil || d.Effect != authorization.EffectModify || len(calls) != 1 {
		t.Fatal("OR dropped constraints", d, calls, err)
	}
	d.Constraints[0].Attributes["fields"] = []string{"changed"}
	if reflect.DeepEqual(d.Constraints, decisions["owned"].Constraints) {
		t.Fatal("shared output constraints")
	}
}

func TestCompositionRejectsMalformedQueriesBeforeEvaluation(t *testing.T) {
	calls := 0
	c := newChecker(t, func(context.Context, authn.SecurityContext, string, resource.Resource) (authorization.Decision, error) {
		calls++
		return authorization.Allow("ok", "test"), nil
	})
	cycle := AllOf(PermissionCheck("read"))
	cycle.All[0] = cycle
	wide := PermissionExpression{Any: make([]PermissionExpression, MaxAuthorizationNodes+1)}
	for i := range wide.Any {
		wide.Any[i] = PermissionCheck("read")
	}
	for _, expr := range []PermissionExpression{{}, AllOf(), AnyOf(), {Permission: "read", Any: []PermissionExpression{PermissionCheck("write")}}, AnyOf(PermissionCheck("read"), PermissionCheck(" ")), cycle, wide} {
		if d, err := c.Authorize(context.Background(), securityForAuthorization(nil), checkerTarget(), expr); err == nil || d.Allowed() {
			t.Fatal("invalid expression allowed", err)
		}
	}
	if calls != 0 {
		t.Fatal("prevalidation performed authorization", calls)
	}
	queries := []AuthorizationQuery{{ID: "one", Resource: checkerTarget(), Expression: PermissionCheck("read")}, {ID: "one", Resource: checkerTarget(), Expression: PermissionCheck("read")}}
	if b, err := c.AuthorizeBatch(context.Background(), securityForAuthorization(nil), queries); err == nil || b.AllAllowed() || calls != 0 {
		t.Fatal(b, err)
	}
	if _, err := c.AuthorizeBatch(context.Background(), securityForAuthorization(nil), nil); err == nil {
		t.Fatal("empty batch accepted")
	}
}

func TestCompositionFailsClosedOnBackendAndConstraintErrors(t *testing.T) {
	outage := errors.New("backend unavailable")
	for _, bad := range []authorization.Decision{{Effect: authorization.EffectAllow, Constraints: []authorization.Constraint{authorization.Limit(1)}}, {Effect: authorization.EffectModify}, {Effect: "unknown"}, {Effect: authorization.EffectModify, Constraints: []authorization.Constraint{authorization.AttributeFilter("owner", "invalid-op", "alice")}}} {
		c := newChecker(t, func(context.Context, authn.SecurityContext, string, resource.Resource) (authorization.Decision, error) {
			return bad, nil
		})
		if d, err := c.AuthorizeAny(context.Background(), securityForAuthorization(nil), checkerTarget(), "read", "admin"); err == nil || d.Allowed() {
			t.Fatal("malformed decision accepted", d, err)
		}
	}
	calls := 0
	c := newChecker(t, func(context.Context, authn.SecurityContext, string, resource.Resource) (authorization.Decision, error) {
		calls++
		return authorization.Allow("ok", "test"), outage
	})
	if d, err := c.AuthorizeAny(context.Background(), securityForAuthorization(nil), checkerTarget(), "read", "admin"); !errors.Is(err, outage) || d.Allowed() || calls != 1 {
		t.Fatal(d, calls, err)
	}
	c = newChecker(t, func(_ context.Context, _ authn.SecurityContext, p string, _ resource.Resource) (authorization.Decision, error) {
		return authorization.Decision{Effect: authorization.EffectModify, Constraints: []authorization.Constraint{authorization.ProjectConstraint(p)}}, nil
	})
	if d, err := c.AuthorizeAll(context.Background(), securityForAuthorization(nil), checkerTarget(), "project-a", "project-b"); !errors.Is(err, authorization.ErrConstraintConflict) || d.Allowed() {
		t.Fatal(d, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if d, err := c.AuthorizeAll(ctx, securityForAuthorization(nil), checkerTarget(), "read"); !errors.Is(err, context.Canceled) || d.Allowed() {
		t.Fatal(d, err)
	}
}

func TestBatchKeepsPerResourceDecisionsAndErrors(t *testing.T) {
	outage := errors.New("unavailable")
	var ids []string
	c := newChecker(t, func(_ context.Context, s authn.SecurityContext, p string, r resource.Resource) (authorization.Decision, error) {
		ids = append(ids, r.ID)
		if s.Principal.ID != "u1" {
			t.Fatal("shared principal mutation")
		}
		s.Principal.ID = "changed"
		switch p {
		case "read":
			return authorization.Allow("ok", "test"), nil
		case "write":
			return authorization.Deny("denied", "test"), nil
		default:
			return authorization.Allow("bad", "test"), outage
		}
	})
	var queries []AuthorizationQuery
	for _, p := range []string{"read", "write", "unavailable"} {
		target := checkerTarget()
		target.ID = p
		queries = append(queries, AuthorizationQuery{ID: p, Resource: target, Expression: PermissionCheck(p)})
	}
	b, err := c.AuthorizeBatch(context.Background(), securityForAuthorization(nil), queries)
	if !errors.Is(err, outage) || b.AllAllowed() || len(b.Results) != 3 || !b.Results[0].Allowed() || b.Results[1].Allowed() || b.Results[2].Allowed() {
		t.Fatal(b, err)
	}
	if !reflect.DeepEqual(ids, []string{"read", "write", "unavailable"}) || b.Results[1].Err != nil || b.Results[2].ID != "unavailable" {
		t.Fatal("lost correlation/error distinction", b, ids)
	}
}

func TestComposedChecksRetainRealCredentialBoundaries(t *testing.T) {
	base := &subjectDecisionAuthorizer{decisions: map[string]authorization.Decision{"u1": authorization.Allow("role granted", "test")}}
	pipeline, err := NewAuthorizationPipeline(base, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewAuthorizationChecker(AuthorizationCheckerConfig{Authorizer: pipeline})
	if err != nil {
		t.Fatal(err)
	}
	s := securityForAuthorization([]string{"read"})
	if d, err := c.AuthorizeAll(context.Background(), s, checkerTarget(), "read", "write"); err != nil || d.Allowed() {
		t.Fatal("composition bypassed scope", d, err)
	}
	if d, err := c.AuthorizeAny(context.Background(), s, checkerTarget(), "write", "read"); err != nil || !d.Allowed() {
		t.Fatal(d, err)
	}
}
