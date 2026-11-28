package gin_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/accountsystem"
	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	authorization "github.com/watertreestar/authz-sdk/authz"
	ginauth "github.com/watertreestar/authz-sdk/middleware/gin"
	"github.com/watertreestar/authz-sdk/middleware/httpauth"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/security"

	ginframework "github.com/gin-gonic/gin"
)

type ginTestAuth struct{ now time.Time }

func (ginTestAuth) Name() string             { return "gin-test" }
func (ginTestAuth) Method() authn.AuthMethod { return authn.MethodBearer }
func (a ginTestAuth) Authenticate(_ context.Context, r authn.AuthRequest) authn.AuthResult {
	for _, c := range r.Credentials {
		if c.Kind != authn.CredentialBearer {
			continue
		}
		if c.Value != "user" {
			return authn.Rejected(authn.ErrInvalidCredentials)
		}
		id, _ := accountsystem.SubjectID("user", "42")
		return authn.AuthenticatedContext(authn.SecurityContext{
			Principal:  authn.Principal{Type: authn.PrincipalUser, ID: id, TenantID: "acme"},
			Credential: authn.CredentialContext{Evidence: []authn.AuthenticationEvidence{{Method: authn.MethodBearer, Assurance: 1, AuthenticatedAt: a.now.Add(-time.Minute)}}},
		})
	}
	return authn.NotApplicable()
}

type ginTestGate struct{}

func (ginTestGate) AuthorizeSecurity(_ context.Context, _ authn.SecurityContext, p string, _ resource.Resource) (authorization.Decision, error) {
	if p == "read" {
		return authorization.Allow("ok", "test"), nil
	}
	return authorization.Deny("denied", "test"), nil
}

func TestGinBindGroupPathValuesStaticResourceAndCallbacks(t *testing.T) {
	type actorKey struct{}
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	var audited []audit.Event

	runtime, err := security.New(security.Config{
		Clock: func() time.Time { return now },
		OnAudit: func(_ *http.Request, events []audit.Event) {
			audited = append(audited, events...)
		},
		Systems: []security.SystemConfig{{
			Name:           "user",
			Authenticators: []authn.Authenticator{ginTestAuth{now: now}},
			Authorizer:     ginTestGate{},
			OnAuthenticated: func(ctx context.Context, sec authn.SecurityContext) context.Context {
				_, localID, _ := accountsystem.ParseSubjectID(sec.Principal.ID)
				return context.WithValue(ctx, actorKey{}, localID)
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	ginframework.SetMode(ginframework.TestMode)
	engine := ginframework.New()
	routes, err := ginauth.Bind(engine.Group("/api/:tenant"), runtime)
	if err != nil {
		t.Fatal(err)
	}

	p := security.Require("user").Permissions(core.PermissionCheck("read")).Resource(func(r *http.Request) (resource.Resource, error) {
		return resource.Resource{Kind: "report", ID: r.PathValue("id"), TenantID: r.PathValue("tenant")}, nil
	})
	if err := routes.GET("/reports/:id", p, func(c *ginframework.Context) {
		target, ok := httpauth.AuthorizedResourceFromContext(c.Request.Context())
		if !ok || target.TenantID != "acme" || target.ID != "42" {
			t.Errorf("unexpected resource: %+v", target)
		}
		if c.Request.Context().Value(actorKey{}) != "42" {
			t.Errorf("missing OnAuthenticated value")
		}
		c.Status(http.StatusNoContent)
	}); err != nil {
		t.Fatal(err)
	}
	if err := routes.GET("/roles", security.Require("user").Permissions(core.PermissionCheck("read")).StaticResource(resource.Resource{TenantID: "acme", AppID: "admin", Kind: "role", ID: "all"}), func(c *ginframework.Context) {
		c.Status(http.StatusOK)
	}); err != nil {
		t.Fatal(err)
	}
	if routes.Routes()[0].Path != "/api/:tenant/reports/:id" {
		t.Fatalf("group metadata missing prefix: %+v", routes.Routes()[0])
	}

	req := httptest.NewRequest(http.MethodGet, "/api/acme/reports/42", nil)
	req.Header.Set("Authorization", "Bearer user")
	req.Header.Set("X-Request-ID", "gin-req-1")
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("status=%d", w.Code)
	}
	if len(audited) != 2 || audited[0].RequestID != "gin-req-1" || audited[1].Outcome != audit.OutcomeSuccess {
		t.Fatalf("audited=%+v", audited)
	}

	// Unauthenticated request denied with 401.
	w = httptest.NewRecorder()
	engine.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/acme/roles", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d", w.Code)
	}
}

type ginSessionStore map[string]authn.Session

func (s ginSessionStore) GetSession(_ context.Context, id string) (authn.Session, error) {
	if value, ok := s[id]; ok {
		return value, nil
	}
	return authn.Session{}, authn.ErrSessionNotFound
}

type ginGateFunc func(context.Context, authn.SecurityContext, string, resource.Resource) (authorization.Decision, error)

func (f ginGateFunc) AuthorizeSecurity(ctx context.Context, sec authn.SecurityContext, p string, r resource.Resource) (authorization.Decision, error) {
	return f(ctx, sec, p, r)
}

type ginApplierFunc func(context.Context, resource.Resource, authorization.EnforcementPlan) (resource.Resource, error)

func (f ginApplierFunc) ApplyEnforcementPlan(ctx context.Context, r resource.Resource, p authorization.EnforcementPlan) (resource.Resource, error) {
	return f(ctx, r, p)
}

func TestGinBindCSRFEnforcementAndNoHandlerPenetration(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	id, _ := accountsystem.SubjectID("user", "42")
	store := ginSessionStore{
		"sid-1": {
			ID: "sid-1", Principal: authn.Principal{Type: authn.PrincipalUser, ID: id, TenantID: "acme"},
			TenantID: "acme", CreatedAt: now.Add(-time.Minute), LastSeenAt: now, AuthenticatedAt: now.Add(-time.Minute),
			ExpiresAt: now.Add(time.Hour), Evidence: []authn.AuthenticationEvidence{{Method: authn.MethodPassword, Assurance: 1, AuthenticatedAt: now.Add(-time.Minute)}},
		},
	}
	sessionAuth, err := authn.NewSessionAuthenticator(store, authn.WithSessionClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	gate := ginGateFunc(func(_ context.Context, _ authn.SecurityContext, p string, _ resource.Resource) (authorization.Decision, error) {
		switch p {
		case "deny":
			return authorization.Deny("denied", "test"), nil
		case "limited":
			return authorization.Decision{
				Effect:      authorization.EffectModify,
				Constraints: []authorization.Constraint{authorization.Limit(5), authorization.FieldDeny("secret")},
			}, nil
		default:
			return authorization.Allow("ok", "test"), nil
		}
	})

	runtime, err := security.New(security.Config{
		Clock: func() time.Time { return now },
		Systems: []security.SystemConfig{{
			Name:           "user",
			Authenticators: []authn.Authenticator{sessionAuth, ginTestAuth{now: now}},
			Authorizer:     gate,
			Request:        httpauth.RequestConfig{SessionCookieName: "user_session"},
			CSRF: &httpauth.CSRFConfig{
				Verifier: httpauth.CSRFTokenVerifierFunc(func(_ context.Context, sessionID, token string) error {
					if sessionID != "sid-1" || token != "good-csrf" {
						return httpauth.ErrCSRFRejected
					}
					return nil
				}),
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	ginframework.SetMode(ginframework.TestMode)
	engine := ginframework.New()
	routes, err := ginauth.Bind(engine, runtime)
	if err != nil {
		t.Fatal(err)
	}

	staticRes := resource.Resource{TenantID: "acme", AppID: "portal", Kind: "report", ID: "r1"}

	// 1. Cookie write route: CSRF failure must block downstream Gin handler chain.
	csrfReached := false
	if err := routes.POST("/write", security.Require("user").Permissions(core.PermissionCheck("write")).StaticResource(staticRes),
		func(c *ginframework.Context) { csrfReached = true; c.Next() },
		func(c *ginframework.Context) { csrfReached = true; c.Status(http.StatusNoContent) },
	); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "https://sdk.example/write", nil)
	req.AddCookie(&http.Cookie{Name: "user_session", Value: "sid-1"})
	req.Header.Set("Origin", "https://sdk.example")
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || csrfReached {
		t.Fatalf("missing CSRF token penetrated Gin handler: status=%d reached=%v", w.Code, csrfReached)
	}
	// Valid CSRF token allows execution.
	req = httptest.NewRequest(http.MethodPost, "https://sdk.example/write", nil)
	req.AddCookie(&http.Cookie{Name: "user_session", Value: "sid-1"})
	req.Header.Set("Origin", "https://sdk.example")
	req.Header.Set("X-CSRF-Token", "good-csrf")
	w = httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent || !csrfReached {
		t.Fatalf("valid CSRF failed: status=%d reached=%v", w.Code, csrfReached)
	}

	// 2. EffectModify + EnforcementPlan applier runs and populates context; missing applier returns 412 without running handler.
	applier := ginApplierFunc(func(_ context.Context, r resource.Resource, plan authorization.EnforcementPlan) (resource.Resource, error) {
		if plan.Limit != 5 || len(plan.FieldDeny) != 1 || plan.FieldDeny[0] != "secret" {
			t.Errorf("unexpected enforcement plan: %+v", plan)
		}
		r.Attributes = map[string]any{"enforced": true}
		return r, nil
	})
	if err := routes.GET("/enforced", security.Require("user").Permissions(core.PermissionCheck("limited")).StaticResource(staticRes).Enforce(applier), func(c *ginframework.Context) {
		res, ok := httpauth.AuthorizedResourceFromContext(c.Request.Context())
		if !ok || res.Attributes["enforced"] != true {
			t.Errorf("missing enforced resource: %+v", res)
		}
		plan, ok := httpauth.EnforcementPlanFromContext(c.Request.Context())
		if !ok || plan.Limit != 5 {
			t.Errorf("missing enforcement plan: %+v", plan)
		}
		c.Status(http.StatusNoContent)
	}); err != nil {
		t.Fatal(err)
	}
	unappliedReached := false
	if err := routes.GET("/unenforced", security.Require("user").Permissions(core.PermissionCheck("limited")).StaticResource(staticRes), func(c *ginframework.Context) {
		unappliedReached = true
		c.Status(http.StatusNoContent)
	}); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, "/enforced", nil)
	req.Header.Set("Authorization", "Bearer user")
	w = httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("enforced Gin route status=%d", w.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/unenforced", nil)
	req.Header.Set("Authorization", "Bearer user")
	w = httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	if w.Code != http.StatusPreconditionFailed || unappliedReached {
		t.Fatalf("unenforced Gin route status=%d reached=%v", w.Code, unappliedReached)
	}

	// 3. 401 and 403 must never penetrate to subsequent Gin handlers.
	deniedReached := false
	if err := routes.GET("/denied", security.Require("user").Permissions(core.PermissionCheck("deny")).StaticResource(staticRes),
		func(c *ginframework.Context) { deniedReached = true; c.Next() },
		func(c *ginframework.Context) { deniedReached = true; c.Status(http.StatusOK) },
	); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	engine.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/denied", nil))
	if w.Code != http.StatusUnauthorized || deniedReached {
		t.Fatalf("401 penetrated Gin handler: status=%d reached=%v", w.Code, deniedReached)
	}
	req = httptest.NewRequest(http.MethodGet, "/denied", nil)
	req.Header.Set("Authorization", "Bearer user")
	w = httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || deniedReached {
		t.Fatalf("403 penetrated Gin handler: status=%d reached=%v", w.Code, deniedReached)
	}
}
