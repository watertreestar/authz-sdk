package httpauth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"authz-sdk/authn"
	authorization "authz-sdk/authz"
	"authz-sdk/resource"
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
