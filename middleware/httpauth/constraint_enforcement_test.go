package httpauth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/watertreestar/authz-sdk/authn"
	authorization "github.com/watertreestar/authz-sdk/authz"
	"github.com/watertreestar/authz-sdk/resource"
)

func TestSecureModifyEnforcement(t *testing.T) {
	for _, mode := range []string{"missing applier", "applier failure", "applied"} {
		t.Run(mode, func(t *testing.T) {
			a := &fakeSecurityAuthorizer{decision: authorization.Decision{Effect: authorization.EffectModify, Constraints: []authorization.Constraint{authorization.FieldDeny("secret")}}}
			var applier *fakeConstraintApplier
			if mode != "missing applier" {
				applier = &fakeConstraintApplier{}
				if mode == "applier failure" {
					applier.err = errors.New("cannot enforce")
				}
			}
			called := false
			resolve := func(*http.Request) (resource.Resource, error) {
				return resource.Resource{Kind: "report", ID: "1", TenantID: "acme"}, nil
			}
			var wrap func(http.Handler) http.Handler
			if applier == nil {
				wrap = RequireSecurity(a, "read", resolve, authn.StepUpRequirement{})
			} else {
				wrap = RequireSecurityWithConstraints(a, "read", resolve, authn.StepUpRequirement{}, applier)
			}
			handler := wrap(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				called = true
				target, ok := AuthorizedResourceFromContext(r.Context())
				if !ok || target.Attributes["constraints_applied"] != "true" {
					t.Fatal("constraints not carried to handler")
				}
			}))
			req := httptest.NewRequest("GET", "/", nil).WithContext(WithSecurityContext(context.Background(), authn.SecurityContext{Principal: authn.Principal{ID: "alice", TenantID: "acme"}}))
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			want := http.StatusPreconditionFailed
			if mode == "applier failure" {
				want = http.StatusInternalServerError
			}
			if mode == "applied" {
				want = http.StatusOK
			}
			if response.Code != want || called != (mode == "applied") {
				t.Fatalf("status=%d called=%v", response.Code, called)
			}
		})
	}
}

type fakePlanApplier struct{ received authorization.EnforcementPlan }

func (a *fakePlanApplier) ApplyEnforcementPlan(_ context.Context, value resource.Resource, plan authorization.EnforcementPlan) (resource.Resource, error) {
	a.received = plan.Clone()
	value.Attributes = map[string]any{"plan_applied": "true"}
	return value, nil
}

func TestSecureModifyTypedEnforcementPlan(t *testing.T) {
	authorizer := &fakeSecurityAuthorizer{decision: authorization.Decision{Effect: authorization.EffectModify, Constraints: []authorization.Constraint{
		authorization.TenantConstraint("acme"), authorization.FieldDeny("secret"), authorization.Limit(10),
	}}}
	applier := &fakePlanApplier{}
	resolve := func(*http.Request) (resource.Resource, error) {
		return resource.Resource{Kind: "report", ID: "1", TenantID: "acme"}, nil
	}
	handler := RequireSecurityWithEnforcementPlan(authorizer, "read", resolve, authn.StepUpRequirement{}, applier)(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		plan, ok := EnforcementPlanFromContext(request.Context())
		if !ok || plan.TenantID != "acme" || plan.Limit != 10 || len(plan.FieldDeny) != 1 {
			t.Fatalf("context plan=%#v ok=%v", plan, ok)
		}
		plan.FieldDeny[0] = "changed"
	}))
	request := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(WithSecurityContext(context.Background(), authn.SecurityContext{Principal: authn.Principal{ID: "alice", TenantID: "acme"}}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || applier.received.TenantID != "acme" || applier.received.FieldDeny[0] != "secret" {
		t.Fatalf("status=%d plan=%#v", response.Code, applier.received)
	}
}
