package httpauth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	authz "authz-sdk"
	"authz-sdk/authn"
)

type fakeAuthorizer struct {
	decision   authz.Decision
	err        error
	calls      int
	subject    authz.Subject
	permission string
	resource   authz.Resource
}

type fakeSecurityAuthorizer struct {
	decision authz.Decision
	err      error
	calls    int
}

func (a *fakeSecurityAuthorizer) AuthorizeSecurity(context.Context, authn.SecurityContext, string, authz.Resource) (authz.Decision, error) {
	a.calls++
	return a.decision, a.err
}

func (a *fakeAuthorizer) Authorize(_ context.Context, subject authz.Subject, permission string, resource authz.Resource) (authz.Decision, error) {
	a.calls++
	a.subject = subject
	a.permission = permission
	a.resource = resource
	return a.decision, a.err
}

func TestRequireAllowsAndPreservesActor(t *testing.T) {
	authorizer := &fakeAuthorizer{decision: authz.Decision{Effect: authz.EffectAllow, Reason: "granted"}}
	actor := authn.Principal{Type: authn.PrincipalService, ID: "gateway", TenantID: "t1"}
	principal := authn.Principal{Type: authn.PrincipalUser, ID: "u1", TenantID: "t1", Actor: &actor}
	called := 0
	handler := Require(authorizer, "order:read", func(*http.Request) (authz.Resource, error) {
		return authz.Resource{Type: "order", ID: "o1", TenantID: "t1"}, nil
	})(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		called++
		decision, ok := DecisionFromContext(request.Context())
		if !ok || !decision.IsAllowed() {
			t.Fatalf("decision = %#v, ok = %v", decision, ok)
		}
	}))
	request := httptest.NewRequest("GET", "/orders/o1", nil)
	request = request.WithContext(WithPrincipal(request.Context(), principal))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if called != 1 || authorizer.calls != 1 || authorizer.permission != "order:read" || authorizer.resource.ID != "o1" {
		t.Fatalf("called=%d authorizer=%#v", called, authorizer)
	}
	if authorizer.subject.Actor == nil || authorizer.subject.Actor.ID != "gateway" {
		t.Fatalf("subject = %#v", authorizer.subject)
	}
}

func TestRequireFailuresSkipDownstream(t *testing.T) {
	tests := []struct {
		name       string
		principal  *authn.Principal
		authorizer *fakeAuthorizer
		resolve    ResourceResolver
		status     int
		wantCalls  int
	}{
		{name: "missing principal", authorizer: &fakeAuthorizer{}, resolve: func(*http.Request) (authz.Resource, error) { return authz.Resource{}, nil }, status: http.StatusUnauthorized},
		{name: "attribute conversion", principal: &authn.Principal{Type: authn.PrincipalUser, ID: "u1", Attributes: map[string]any{"count": 1}}, authorizer: &fakeAuthorizer{}, resolve: func(*http.Request) (authz.Resource, error) { return authz.Resource{}, nil }, status: http.StatusInternalServerError},
		{name: "resource error", principal: &authn.Principal{Type: authn.PrincipalUser, ID: "u1"}, authorizer: &fakeAuthorizer{}, resolve: func(*http.Request) (authz.Resource, error) { return authz.Resource{}, errors.New("bad resource") }, status: http.StatusInternalServerError},
		{name: "authorizer error", principal: &authn.Principal{Type: authn.PrincipalUser, ID: "u1"}, authorizer: &fakeAuthorizer{err: errors.New("down")}, resolve: func(*http.Request) (authz.Resource, error) { return authz.Resource{}, nil }, status: http.StatusInternalServerError, wantCalls: 1},
		{name: "deny", principal: &authn.Principal{Type: authn.PrincipalUser, ID: "u1"}, authorizer: &fakeAuthorizer{decision: authz.Decision{Effect: authz.EffectDeny}}, resolve: func(*http.Request) (authz.Resource, error) { return authz.Resource{}, nil }, status: http.StatusForbidden, wantCalls: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			called := 0
			handler := Require(tt.authorizer, "order:read", tt.resolve)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called++ }))
			request := httptest.NewRequest("GET", "/", nil)
			if tt.principal != nil {
				request = request.WithContext(WithPrincipal(request.Context(), *tt.principal))
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != tt.status || called != 0 || tt.authorizer.calls != tt.wantCalls {
				t.Fatalf("status=%d called=%d authCalls=%d", response.Code, called, tt.authorizer.calls)
			}
		})
	}
}

func TestRequireSecurityStepUpAndAuthorization(t *testing.T) {
	now := time.Now()
	resolve := func(*http.Request) (authz.Resource, error) { return authz.Resource{TenantID: "t1"}, nil }
	security := authn.SecurityContext{
		Principal: authn.Principal{Type: authn.PrincipalUser, ID: "u1", TenantID: "t1"},
		Credential: authn.CredentialContext{Evidence: []authn.AuthenticationEvidence{
			{Method: authn.MethodPassword, Assurance: 1, AuthenticatedAt: now},
		}},
	}

	t.Run("Step-up不足返回401", func(t *testing.T) {
		authorizer := &fakeSecurityAuthorizer{decision: authz.Decision{Effect: authz.EffectAllow}}
		handler := RequireSecurity(authorizer, "order:cancel", resolve, authn.StepUpRequirement{MinimumAssurance: 2})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Fatal("downstream handler must not run")
		}))
		request := httptest.NewRequest("POST", "/orders/1/cancel", nil)
		request = request.WithContext(WithSecurityContext(request.Context(), security))
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized || authorizer.calls != 0 {
			t.Fatalf("status=%d calls=%d", response.Code, authorizer.calls)
		}
	})

	t.Run("凭证范围拒绝返回403", func(t *testing.T) {
		authorizer := &fakeSecurityAuthorizer{decision: authz.Decision{Effect: authz.EffectDeny}}
		called := 0
		handler := RequireSecurity(authorizer, "order:cancel", resolve, authn.StepUpRequirement{})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called++ }))
		request := httptest.NewRequest("POST", "/orders/1/cancel", nil)
		request = request.WithContext(WithSecurityContext(request.Context(), security))
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusForbidden || authorizer.calls != 1 || called != 0 {
			t.Fatalf("status=%d calls=%d downstream=%d", response.Code, authorizer.calls, called)
		}
	})
}
