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

type chiSessionStore map[string]authn.Session

func (s chiSessionStore) GetSession(_ context.Context, id string) (authn.Session, error) {
	if value, ok := s[id]; ok {
		return value, nil
	}
	return authn.Session{}, authn.ErrSessionNotFound
}

type chiGateFunc func(context.Context, authn.SecurityContext, string, resource.Resource) (authorization.Decision, error)

func (f chiGateFunc) AuthorizeSecurity(ctx context.Context, sec authn.SecurityContext, p string, r resource.Resource) (authorization.Decision, error) {
	return f(ctx, sec, p, r)
}

type chiApplierFunc func(context.Context, resource.Resource, authorization.EnforcementPlan) (resource.Resource, error)

func (f chiApplierFunc) ApplyEnforcementPlan(ctx context.Context, r resource.Resource, p authorization.EnforcementPlan) (resource.Resource, error) {
	return f(ctx, r, p)
}

func TestChiBindCSRFAndEnforcementPlan(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	id, _ := accountsystem.SubjectID("user", "42")
	store := chiSessionStore{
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
	gate := chiGateFunc(func(_ context.Context, _ authn.SecurityContext, p string, _ resource.Resource) (authorization.Decision, error) {
		if p == "limited" {
			return authorization.Decision{
				Effect:      authorization.EffectModify,
				Constraints: []authorization.Constraint{authorization.Limit(5), authorization.FieldDeny("secret")},
			}, nil
		}
		return authorization.Allow("ok", "test"), nil
	})
	runtime, err := security.New(security.Config{
		Clock: func() time.Time { return now },
		Systems: []security.SystemConfig{{
			Name:           "user",
			Authenticators: []authn.Authenticator{sessionAuth, chiTestAuth{now: now}},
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

	router := chiframework.NewRouter()
	routes, err := chiauth.Bind(router, runtime)
	if err != nil {
		t.Fatal(err)
	}
	staticRes := resource.Resource{TenantID: "acme", AppID: "portal", Kind: "report", ID: "r1"}

	// 1. CSRF rejection blocks downstream chi handler.
	csrfReached := false
	if err := routes.POST("/write", security.Require("user").Permissions(core.PermissionCheck("write")).StaticResource(staticRes), func(w http.ResponseWriter, _ *http.Request) {
		csrfReached = true
		w.WriteHeader(http.StatusNoContent)
	}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "https://sdk.example/write", nil)
	req.AddCookie(&http.Cookie{Name: "user_session", Value: "sid-1"})
	req.Header.Set("Origin", "https://sdk.example")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || csrfReached {
		t.Fatalf("missing CSRF token reached chi handler: status=%d reached=%v", w.Code, csrfReached)
	}
	req = httptest.NewRequest(http.MethodPost, "https://sdk.example/write", nil)
	req.AddCookie(&http.Cookie{Name: "user_session", Value: "sid-1"})
	req.Header.Set("Origin", "https://sdk.example")
	req.Header.Set("X-CSRF-Token", "good-csrf")
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent || !csrfReached {
		t.Fatalf("valid CSRF failed on chi: status=%d reached=%v", w.Code, csrfReached)
	}

	// 2. EnforcementPlan applier runs and populates context; missing applier fails with 412.
	applier := chiApplierFunc(func(_ context.Context, r resource.Resource, plan authorization.EnforcementPlan) (resource.Resource, error) {
		if plan.Limit != 5 || len(plan.FieldDeny) != 1 || plan.FieldDeny[0] != "secret" {
			t.Errorf("unexpected enforcement plan: %+v", plan)
		}
		r.Attributes = map[string]any{"enforced": true}
		return r, nil
	})
	if err := routes.GET("/enforced", security.Require("user").Permissions(core.PermissionCheck("limited")).StaticResource(staticRes).Enforce(applier), func(w http.ResponseWriter, r *http.Request) {
		res, ok := httpauth.AuthorizedResourceFromContext(r.Context())
		if !ok || res.Attributes["enforced"] != true {
			t.Errorf("missing enforced resource: %+v", res)
		}
		plan, ok := httpauth.EnforcementPlanFromContext(r.Context())
		if !ok || plan.Limit != 5 {
			t.Errorf("missing enforcement plan: %+v", plan)
		}
		w.WriteHeader(http.StatusNoContent)
	}); err != nil {
		t.Fatal(err)
	}
	unenforcedReached := false
	if err := routes.GET("/unenforced", security.Require("user").Permissions(core.PermissionCheck("limited")).StaticResource(staticRes), func(w http.ResponseWriter, _ *http.Request) {
		unenforcedReached = true
		w.WriteHeader(http.StatusNoContent)
	}); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, "/enforced", nil)
	req.Header.Set("Authorization", "Bearer user")
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("enforced chi route status=%d", w.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/unenforced", nil)
	req.Header.Set("Authorization", "Bearer user")
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusPreconditionFailed || unenforcedReached {
		t.Fatalf("unenforced chi route status=%d reached=%v", w.Code, unenforcedReached)
	}
}
