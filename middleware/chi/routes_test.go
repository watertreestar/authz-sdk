package chi_test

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
	chiauth "github.com/watertreestar/authz-sdk/middleware/chi"
	"github.com/watertreestar/authz-sdk/middleware/httpauth"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/security"

	chiframework "github.com/go-chi/chi/v5"
)

type chiTestAuth struct{ now time.Time }

func (chiTestAuth) Name() string             { return "chi-test" }
func (chiTestAuth) Method() authn.AuthMethod { return authn.MethodBearer }
func (a chiTestAuth) Authenticate(_ context.Context, r authn.AuthRequest) authn.AuthResult {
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

type chiTestGate struct{}

func (chiTestGate) AuthorizeSecurity(_ context.Context, _ authn.SecurityContext, p string, _ resource.Resource) (authorization.Decision, error) {
	if p == "role:list" {
		return authorization.Allow("ok", "test"), nil
	}
	return authorization.Deny("denied", "test"), nil
}

func TestChiBindStaticResourceOnAuthenticatedAndOnAudit(t *testing.T) {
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
			Authenticators: []authn.Authenticator{chiTestAuth{now: now}},
			Authorizer:     chiTestGate{},
			OnAuthenticated: func(ctx context.Context, sec authn.SecurityContext) context.Context {
				_, localID, _ := accountsystem.ParseSubjectID(sec.Principal.ID)
				return context.WithValue(ctx, actorKey{}, localID)
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	router := chiframework.NewRouter()
	routes, err := chiauth.Bind(router, runtime)
	if err != nil {
		t.Fatal(err)
	}
	// Invalid static resource rejected at registration time.
	if err := routes.GET("/bad", security.Require("user").Permissions(core.PermissionCheck("role:list")).StaticResource(resource.Resource{}), func(http.ResponseWriter, *http.Request) {}); err == nil {
		t.Fatal("invalid static resource accepted by chi Bind")
	}

	p := security.Require("user").
		Permissions(core.PermissionCheck("role:list")).
		StaticResource(resource.Resource{TenantID: "acme", AppID: "admin", Kind: "role", ID: "all"})
	if err := routes.GET("/roles", p, func(w http.ResponseWriter, r *http.Request) {
		if r.Context().Value(actorKey{}) != "42" {
			t.Errorf("missing host actor in chi handler: %v", r.Context().Value(actorKey{}))
		}
		res, ok := httpauth.AuthorizedResourceFromContext(r.Context())
		if !ok || res.Kind != "role" || res.AppID != "admin" {
			t.Errorf("unexpected resource: %+v", res)
		}
		w.WriteHeader(http.StatusOK)
	}); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/roles", nil)
	req.Header.Set("Authorization", "Bearer user")
	req.Header.Set("X-Request-ID", "chi-req-1")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d", w.Code)
	}
	if len(audited) != 2 || audited[0].RequestID != "chi-req-1" || audited[1].Category != audit.CategoryAuthorization || audited[1].Outcome != audit.OutcomeSuccess {
		t.Fatalf("audited=%+v", audited)
	}
}

func TestChiNativeGroupsExposeUnifiedPathValuesAndRejectDuplicateRoutes(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	runtime, err := security.New(security.Config{
		Clock: func() time.Time { return now },
		Systems: []security.SystemConfig{
			{Name: "user", Authenticators: []authn.Authenticator{chiTestAuth{now: now}}, Authorizer: chiTestGate{}},
			{Name: "admin", Authenticators: []authn.Authenticator{chiTestAuth{now: now}}, Authorizer: chiTestGate{}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Native chi.Route group exposes {tenant} and {id} via request.PathValue.
	p := security.Require("user").Permissions(core.PermissionCheck("role:list")).Resource(func(r *http.Request) (resource.Resource, error) {
		return resource.Resource{Kind: "report", ID: r.PathValue("id"), TenantID: r.PathValue("tenant")}, nil
	})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target, ok := httpauth.AuthorizedResourceFromContext(r.Context())
		if !ok || target.TenantID != "acme" || target.ID != "42" {
			t.Errorf("unexpected resource target: %+v", target)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	router := chiframework.NewRouter()
	router.Route("/api/{tenant}", func(sub chiframework.Router) {
		routes, err := chiauth.Bind(sub, runtime)
		if err != nil {
			t.Fatal(err)
		}
		if err := routes.GET("/reports/{id}", p, h); err != nil {
			t.Fatal(err)
		}
	})
	req := httptest.NewRequest(http.MethodGet, "/api/acme/reports/42", nil)
	req.Header.Set("Authorization", "Bearer user")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("group route status=%d", w.Code)
	}

	// 2. Rejects native overwrite and renamed parameter duplicates across Bind instances.
	dupRouter := chiframework.NewRouter()
	first, err := chiauth.Bind(dupRouter, runtime)
	if err != nil {
		t.Fatal(err)
	}
	second, err := chiauth.Bind(dupRouter, runtime)
	if err != nil {
		t.Fatal(err)
	}
	noop := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	if err := first.GET("/reports/{id}", security.Require("admin"), noop); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/reports/{id}", "/reports/{name}"} {
		if err := second.GET(path, security.Public(), noop); err == nil {
			t.Fatalf("native route overwritten for %s", path)
		}
	}
	if len(second.Routes()) != 0 {
		t.Fatalf("failed route metadata survived: %+v", second.Routes())
	}
	w = httptest.NewRecorder()
	dupRouter.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/reports/42", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("original authentication lost: status=%d", w.Code)
	}
}
