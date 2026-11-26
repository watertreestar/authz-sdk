package hostintegration_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	authz "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	authorization "github.com/watertreestar/authz-sdk/authz"
	"github.com/watertreestar/authz-sdk/middleware/httpauth"
	"github.com/watertreestar/authz-sdk/resource"
)

type planAuthorizer struct{}

func (planAuthorizer) AuthorizeSecurity(context.Context, authn.SecurityContext, string, resource.Resource) (authorization.Decision, error) {
	return authorization.Decision{Effect: authorization.EffectModify, Constraints: []authorization.Constraint{
		authorization.TenantConstraint("tenant-a"),
		authorization.FieldDeny("internal_note"),
		authorization.Limit(25),
	}}, nil
}

type repositoryPlanApplier struct{ received authorization.EnforcementPlan }

func (a *repositoryPlanApplier) ApplyEnforcementPlan(_ context.Context, target resource.Resource, plan authorization.EnforcementPlan) (resource.Resource, error) {
	if err := plan.Validate(nil); err != nil {
		return resource.Resource{}, err
	}
	a.received = plan.Clone()
	target.Attributes = map[string]any{"repository_plan_applied": true}
	return target, nil
}

func TestTypedEnforcementPlanReachesRepositoryBoundary(t *testing.T) {
	applier := &repositoryPlanApplier{}
	resolve := func(*http.Request) (resource.Resource, error) {
		return resource.Resource{Kind: "report", ID: "report-1", TenantID: "tenant-a"}, nil
	}
	handler := httpauth.RequireSecurityWithEnforcementPlan(planAuthorizer{}, "report.read", resolve, authn.StepUpRequirement{}, applier)(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		plan, ok := httpauth.EnforcementPlanFromContext(request.Context())
		if !ok || plan.TenantID != "tenant-a" || plan.Limit != 25 {
			t.Fatalf("unexpected context plan: %#v", plan)
		}
		target, ok := httpauth.AuthorizedResourceFromContext(request.Context())
		if !ok || target.Attributes["repository_plan_applied"] != true {
			t.Fatal("repository boundary did not apply the plan")
		}
	}))

	request := httptest.NewRequest(http.MethodGet, "/reports", nil)
	security := authn.SecurityContext{Principal: authn.Principal{ID: "alice", TenantID: "tenant-a"}}
	request = request.WithContext(httpauth.WithSecurityContext(request.Context(), security))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || applier.received.FieldDeny[0] != "internal_note" {
		t.Fatalf("status=%d plan=%#v", response.Code, applier.received)
	}

	blocked := httpauth.RequireSecurity(planAuthorizer{}, "report.read", resolve, authn.StepUpRequirement{})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("handler must not run without a plan applier")
	}))
	response = httptest.NewRecorder()
	blocked.ServeHTTP(response, request)
	if response.Code != http.StatusPreconditionFailed {
		t.Fatalf("status without applier = %d, want %d (%v)", response.Code, http.StatusPreconditionFailed, authz.ErrConstraintEnforcementRequired)
	}
}
