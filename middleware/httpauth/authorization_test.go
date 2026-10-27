package httpauth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	authz "authz-sdk"
	"authz-sdk/audit"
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

type fakeConstraintApplier struct {
	called int
	err    error
}

func (a *fakeConstraintApplier) ApplyConstraints(_ context.Context, resource authz.Resource, constraints []authz.Constraint) (authz.Resource, error) {
	a.called++
	if a.err != nil {
		return authz.Resource{}, a.err
	}
	if resource.Attributes == nil {
		resource.Attributes = map[string]string{}
	}
	resource.Attributes["constraints_applied"] = "true"
	return resource, nil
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

func TestRequireModifyFailsClosedUnlessConstraintsAreApplied(t *testing.T) {
	principal := authn.Principal{Type: authn.PrincipalUser, ID: "u1", TenantID: "t1"}
	decision := authz.Decision{Effect: authz.EffectModify, Constraints: []authz.Constraint{{Kind: "tenant", Attributes: map[string]any{"id": "t1"}}}}
	resolve := func(*http.Request) (authz.Resource, error) { return authz.Resource{TenantID: "t1"}, nil }

	request := httptest.NewRequest("GET", "/", nil)
	request = request.WithContext(WithPrincipal(request.Context(), principal))
	response := httptest.NewRecorder()
	called := 0
	Require(&fakeAuthorizer{decision: decision}, "read", resolve)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called++ })).ServeHTTP(response, request)
	if response.Code != http.StatusPreconditionFailed || called != 0 {
		t.Fatalf("status=%d called=%d", response.Code, called)
	}

	applier := &fakeConstraintApplier{}
	response = httptest.NewRecorder()
	RequireWithConstraints(&fakeAuthorizer{decision: decision}, "read", resolve, applier)(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		called++
		resource, ok := AuthorizedResourceFromContext(request.Context())
		if !ok || resource.Attributes["constraints_applied"] != "true" {
			t.Fatalf("resource=%#v ok=%v", resource, ok)
		}
	})).ServeHTTP(response, request)
	if response.Code != http.StatusOK || called != 1 || applier.called != 1 {
		t.Fatalf("status=%d called=%d applied=%d", response.Code, called, applier.called)
	}
}

func TestRequireSecurityPreservesAuditEventsOnError(t *testing.T) {
	security := authn.SecurityContext{Principal: authn.Principal{Type: authn.PrincipalUser, ID: "u1", TenantID: "t1"}}
	authorizer := &fakeSecurityAuthorizer{err: errors.New("backend unavailable"), decision: authz.Decision{AuditEvents: []audit.Event{{Category: audit.CategoryAuthorization, Action: "authorize", Outcome: audit.OutcomeFailure, At: time.Now()}}}}
	seen := false
	responder := func(writer http.ResponseWriter, request *http.Request, status int, _ error) {
		events, ok := AuditEventsFromContext(request.Context())
		seen = ok && len(events) == 1
		writer.WriteHeader(status)
	}
	handler := RequireSecurity(authorizer, "read", func(*http.Request) (authz.Resource, error) { return authz.Resource{}, nil }, authn.StepUpRequirement{}, responder)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("downstream must not run")
	}))
	request := httptest.NewRequest("GET", "/", nil)
	request.Header.Set("X-Request-ID", "request-1")
	request = request.WithContext(WithSecurityContext(request.Context(), security))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusInternalServerError || !seen {
		t.Fatalf("status=%d seen=%v", response.Code, seen)
	}
}
