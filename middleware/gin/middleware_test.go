package gin

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	authz "authz-sdk"
	"authz-sdk/authn"
	"authz-sdk/middleware/httpauth"
	ginframework "github.com/gin-gonic/gin"
)

type fakeManager struct{ result authn.AuthResult }

func (m fakeManager) Authenticate(context.Context, authn.AuthRequest) authn.AuthResult {
	return m.result
}

type fakeAuthorizer struct {
	decision authz.Decision
	err      error
	calls    int
}

type fakeSecurityAuthorizer struct {
	decision authz.Decision
	calls    int
}

func (a *fakeSecurityAuthorizer) AuthorizeSecurity(context.Context, authn.SecurityContext, string, authz.Resource) (authz.Decision, error) {
	a.calls++
	return a.decision, nil
}

func (a *fakeAuthorizer) Authorize(context.Context, authz.Subject, string, authz.Resource) (authz.Decision, error) {
	a.calls++
	return a.decision, a.err
}

func TestGinAuthenticationAndAuthorizationSuccess(t *testing.T) {
	ginframework.SetMode(ginframework.TestMode)
	engine := ginframework.New()
	authorizer := &fakeAuthorizer{decision: authz.Decision{Effect: authz.EffectAllow}}
	handled := 0
	engine.Use(Authentication(fakeManager{result: authn.Authenticated(authn.Principal{Type: authn.PrincipalUser, ID: "u1"}, authn.MethodBearer, 1)}, httpauth.RequestConfig{}))
	engine.GET("/orders/:id", Require(authorizer, "order:read", func(request *http.Request) (authz.Resource, error) {
		return authz.Resource{Type: "order", ID: "o1"}, nil
	}), func(ctx *ginframework.Context) {
		handled++
		principal, principalOK := httpauth.PrincipalFromContext(ctx.Request.Context())
		decision, decisionOK := httpauth.DecisionFromContext(ctx.Request.Context())
		if !principalOK || principal.ID != "u1" || !decisionOK || !decision.IsAllowed() {
			t.Fatalf("principal=%#v decision=%#v", principal, decision)
		}
		ctx.String(http.StatusOK, "ok")
	})
	response := httptest.NewRecorder()
	engine.ServeHTTP(response, httptest.NewRequest("GET", "/orders/o1", nil))
	if response.Code != http.StatusOK || response.Body.String() != "ok" || handled != 1 || authorizer.calls != 1 {
		t.Fatalf("status=%d body=%q handled=%d calls=%d", response.Code, response.Body.String(), handled, authorizer.calls)
	}
}

func TestGinMiddlewareAbortsFailures(t *testing.T) {
	ginframework.SetMode(ginframework.TestMode)
	tests := []struct {
		name       string
		middleware ginframework.HandlerFunc
		principal  bool
		status     int
	}{
		{name: "authentication", middleware: Authentication(fakeManager{result: authn.Rejected(authn.ErrInvalidCredentials)}, httpauth.RequestConfig{}), status: http.StatusUnauthorized},
		{name: "authorization missing identity", middleware: Require(&fakeAuthorizer{decision: authz.Decision{Effect: authz.EffectDeny}}, "order:read", func(*http.Request) (authz.Resource, error) { return authz.Resource{}, nil }), status: http.StatusUnauthorized},
		{name: "authorization denied", principal: true, middleware: Require(&fakeAuthorizer{decision: authz.Decision{Effect: authz.EffectDeny}}, "order:read", func(*http.Request) (authz.Resource, error) { return authz.Resource{}, nil }), status: http.StatusForbidden},
		{name: "internal", middleware: Authentication(fakeManager{}, httpauth.RequestConfig{ResolveTenantID: func(*http.Request) (string, error) { return "", errors.New("down") }}), status: http.StatusInternalServerError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			engine := ginframework.New()
			handled := 0
			if tt.principal {
				engine.Use(func(ctx *ginframework.Context) {
					principal := authn.Principal{Type: authn.PrincipalUser, ID: "u1"}
					ctx.Request = ctx.Request.WithContext(httpauth.WithPrincipal(ctx.Request.Context(), principal))
					ctx.Next()
				})
			}
			engine.Use(tt.middleware)
			engine.GET("/", func(*ginframework.Context) { handled++ })
			response := httptest.NewRecorder()
			engine.ServeHTTP(response, httptest.NewRequest("GET", "/", nil))
			if response.Code != tt.status || handled != 0 || response.Body.Len() == 0 {
				t.Fatalf("status=%d body=%q handled=%d", response.Code, response.Body.String(), handled)
			}
		})
	}
}

func TestGinRequireSecurity(t *testing.T) {
	ginframework.SetMode(ginframework.TestMode)
	security := authn.SecurityContext{
		Principal: authn.Principal{Type: authn.PrincipalUser, ID: "u1", TenantID: "t1"},
		Credential: authn.CredentialContext{Evidence: []authn.AuthenticationEvidence{
			{Method: authn.MethodPassword, Assurance: 1, AuthenticatedAt: time.Now()},
		}},
	}
	resolve := func(*http.Request) (authz.Resource, error) { return authz.Resource{TenantID: "t1"}, nil }
	tests := []struct {
		name        string
		requirement authn.StepUpRequirement
		decision    authz.Decision
		status      int
		wantCalls   int
	}{
		{name: "step-up", requirement: authn.StepUpRequirement{MinimumAssurance: 2}, decision: authz.Decision{Effect: authz.EffectAllow}, status: http.StatusUnauthorized},
		{name: "scope denied", decision: authz.Decision{Effect: authz.EffectDeny}, status: http.StatusForbidden, wantCalls: 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			engine := ginframework.New()
			authorizer := &fakeSecurityAuthorizer{decision: test.decision}
			engine.Use(func(ctx *ginframework.Context) {
				ctx.Request = ctx.Request.WithContext(httpauth.WithSecurityContext(ctx.Request.Context(), security))
				ctx.Next()
			})
			engine.Use(RequireSecurity(authorizer, "order:cancel", resolve, test.requirement))
			handled := 0
			engine.GET("/", func(*ginframework.Context) { handled++ })
			response := httptest.NewRecorder()
			engine.ServeHTTP(response, httptest.NewRequest("GET", "/", nil))
			if response.Code != test.status || authorizer.calls != test.wantCalls || handled != 0 {
				t.Fatalf("status=%d calls=%d handled=%d", response.Code, authorizer.calls, handled)
			}
		})
	}
}
