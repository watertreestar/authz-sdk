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
		if c.Kind == authn.CredentialBearer && c.Value == "user" {
			id, _ := accountsystem.SubjectID("user", "42")
			return authn.AuthenticatedContext(authn.SecurityContext{
				Principal:  authn.Principal{Type: authn.PrincipalUser, ID: id, TenantID: "acme"},
				Credential: authn.CredentialContext{Evidence: []authn.AuthenticationEvidence{{Method: authn.MethodBearer, Assurance: 1, AuthenticatedAt: a.now.Add(-time.Minute)}}},
			})
		}
	}
	return authn.Rejected(authn.ErrInvalidCredentials)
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
