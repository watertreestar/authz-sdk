package security_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/accountsystem"
	"github.com/watertreestar/authz-sdk/authn"
	authorization "github.com/watertreestar/authz-sdk/authz"
	chiauth "github.com/watertreestar/authz-sdk/middleware/chi"
	ginauth "github.com/watertreestar/authz-sdk/middleware/gin"
	"github.com/watertreestar/authz-sdk/middleware/httpauth"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/sdkerr"
	"github.com/watertreestar/authz-sdk/security"
	"github.com/watertreestar/authz-sdk/security/policy"

	ginframework "github.com/gin-gonic/gin"
	chiframework "github.com/go-chi/chi/v5"
)

var now = time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)

// Only test fixtures recognize these readable strings as credentials.
type testCredentials struct{}

func (testCredentials) Name() string             { return "test-credentials" }
func (testCredentials) Method() authn.AuthMethod { return authn.MethodBearer }
func (testCredentials) Authenticate(_ context.Context, r authn.AuthRequest) authn.AuthResult {
	for _, c := range r.Credentials {
		if c.Kind != authn.CredentialBearer {
			continue
		}
		if c.Value == "unavailable" {
			return authn.Rejected(authn.ErrAuthenticationUnavailable)
		}
		if c.Value != "user" && c.Value != "admin" {
			return authn.Rejected(authn.ErrInvalidCredentials)
		}
		id, _ := accountsystem.SubjectID(c.Value, "123")
		return authn.AuthenticatedContext(authn.SecurityContext{Principal: authn.Principal{Type: authn.PrincipalUser, ID: id, TenantID: "tenant"}, Credential: authn.CredentialContext{Evidence: []authn.AuthenticationEvidence{{Method: authn.MethodBearer, Assurance: 1, AuthenticatedAt: now.Add(-time.Minute)}}}})
	}
	return authn.NotApplicable()
}

type authorizeFunc func(context.Context, authn.SecurityContext, string, resource.Resource) (authorization.Decision, error)

func (f authorizeFunc) AuthorizeSecurity(c context.Context, s authn.SecurityContext, p string, r resource.Resource) (authorization.Decision, error) {
	return f(c, s, p, r)
}

type applyFunc func(context.Context, resource.Resource, authorization.EnforcementPlan) (resource.Resource, error)

func (f applyFunc) ApplyEnforcementPlan(c context.Context, r resource.Resource, p authorization.EnforcementPlan) (resource.Resource, error) {
	return f(c, r, p)
}

func runtimeConfig() security.Config {
	gate := authorizeFunc(func(_ context.Context, _ authn.SecurityContext, p string, _ resource.Resource) (authorization.Decision, error) {
		switch p {
		case "deny":
			return authorization.Deny("denied", "test"), nil
		case "error":
			return authorization.Decision{}, sdkerr.New(sdkerr.CodeUnknown, sdkerr.ClassUnavailable, "provider unavailable")
		case "limited":
			return authorization.Decision{Effect: authorization.EffectModify, Constraints: []authorization.Constraint{authorization.Limit(5)}}, nil
		case "fields":
			return authorization.Decision{Effect: authorization.EffectModify, Constraints: []authorization.Constraint{authorization.FieldDeny("secret")}}, nil
		default:
			return authorization.Allow("allowed", "test"), nil
		}
	})
	return security.Config{Clock: func() time.Time { return now }, Systems: []security.SystemConfig{
		{Name: "user", Authenticators: []authn.Authenticator{testCredentials{}}, Authorizer: gate},
		{Name: "admin", Authenticators: []authn.Authenticator{testCredentials{}}, Authorizer: gate},
	}}
}

type routeAdapter struct {
	http.Handler
	register func(string, string, policy.Policy, http.Handler) error
	routes   func() []httpauth.Route
}

func adapter(t *testing.T, framework string, runtime *security.Runtime) routeAdapter {
	t.Helper()
	switch framework {
	case "http":
		mux := http.NewServeMux()
		routes, err := httpauth.Bind(mux, runtime)
		if err != nil {
			t.Fatal(err)
		}
		return routeAdapter{mux, routes.Handle, routes.Routes}
	case "chi":
		mux := chiframework.NewRouter()
		routes, err := chiauth.Bind(mux, runtime)
		if err != nil {
			t.Fatal(err)
		}
		return routeAdapter{mux, routes.Handle, routes.Routes}
	case "gin":
		ginframework.SetMode(ginframework.TestMode)
		mux := ginframework.New()
		routes, err := ginauth.Bind(mux, runtime)
		if err != nil {
			t.Fatal(err)
		}
		return routeAdapter{mux, func(method, path string, p policy.Policy, h http.Handler) error {
			path = strings.ReplaceAll(path, "{id}", ":id")
			return routes.Handle(method, path, p, func(c *ginframework.Context) { h.ServeHTTP(c.Writer, c.Request) })
		}, routes.Routes}
	default:
		t.Fatal(framework)
		return routeAdapter{}
	}
}

func resolveReport(r *http.Request) (resource.Resource, error) {
	id := r.PathValue("id")
	if id == "" {
		id = "report"
	}
	return resource.Resource{TenantID: "tenant", AppID: "reports", Kind: "report", ID: id}, nil
}

func TestRouteAuthenticationAcrossFrameworks(t *testing.T) {
	for _, framework := range []string{"http", "chi", "gin"} {
		t.Run(framework, func(t *testing.T) {
			runtime, err := security.New(runtimeConfig())
			if err != nil {
				t.Fatal(err)
			}
			router := adapter(t, framework, runtime)
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				s, exists := httpauth.SecurityContextFromContext(r.Context())
				if !exists {
					_, _ = w.Write([]byte("anonymous"))
					return
				}
				system, id, err := accountsystem.ParseSubjectID(s.Principal.ID)
				if err != nil || id != "123" {
					t.Error("unexpected identity", s)
				}
				_, _ = w.Write([]byte(system))
			})
			for path, policy := range map[string]policy.Policy{"/public": security.Public(), "/optional": security.Optional("user"), "/user": security.Require("user"), "/admin": security.Require("admin"), "/strong": security.Require("admin").StepUp(authn.StepUpRequirement{MinimumAssurance: 2}), "/fresh": security.Require("user").StepUp(authn.StepUpRequirement{MaximumAge: 2 * time.Minute})} {
				if err := router.register("GET", path, policy, handler); err != nil {
					t.Fatal(err)
				}
			}
			for _, test := range []struct {
				path, header string
				status       int
				body         string
			}{
				{"/public", "Bearer bad", 200, "anonymous"}, {"/public", "garbage", 200, "anonymous"},
				{"/optional", "", 200, "anonymous"}, {"/optional", "Bearer user", 200, "user"},
				{"/optional", "Bearer bad", 401, ""}, {"/optional", "Bearer unavailable", 503, ""}, {"/optional", "Basic abc", 401, ""},
				{"/optional", "Bearer admin", 401, ""}, {"/user", "", 401, ""}, {"/user", "Bearer user", 200, "user"},
				{"/admin", "Bearer user", 401, ""}, {"/admin", "Bearer admin", 200, "admin"}, {"/strong", "Bearer admin", 401, ""}, {"/fresh", "Bearer user", 200, "user"},
			} {
				r := httptest.NewRequest("GET", test.path, nil)
				if test.header != "" {
					r.Header.Set("Authorization", test.header)
				}
				w := httptest.NewRecorder()
				router.ServeHTTP(w, r)
				if w.Code != test.status || (test.body != "" && w.Body.String() != test.body) {
					t.Errorf("%s %q: %d %q", test.path, test.header, w.Code, w.Body.String())
				}
			}
			r := httptest.NewRequest("GET", "/optional", nil)
			r.Header.Add("Authorization", "Bearer user")
			r.Header.Add("Authorization", "Bearer admin")
			w := httptest.NewRecorder()
			router.ServeHTTP(w, r)
			if w.Code != 401 {
				t.Fatal("duplicate credentials accepted", w.Code)
			}
		})
	}
}

func TestExpressionsAndEnforcementAcrossFrameworks(t *testing.T) {
	for _, framework := range []string{"http", "chi", "gin"} {
		t.Run(framework, func(t *testing.T) {
			runtime, err := security.New(runtimeConfig())
			if err != nil {
				t.Fatal(err)
			}
			router := adapter(t, framework, runtime)
			applier := applyFunc(func(_ context.Context, r resource.Resource, plan authorization.EnforcementPlan) (resource.Resource, error) {
				if plan.Limit != 5 {
					t.Error("lost row limit", plan)
				}
				r.Attributes = map[string]any{"enforced": true}
				return r, nil
			})
			read := core.PermissionCheck("read")
			for _, test := range []struct {
				path       string
				expression core.PermissionExpression
				enforce    bool
				status     int
			}{
				{"/and/{id}", core.AllOf(read, core.PermissionCheck("deny")), false, 403},
				{"/or/{id}", core.AnyOf(core.PermissionCheck("deny"), read), false, 200},
				{"/error/{id}", core.AnyOf(core.PermissionCheck("error"), read), false, 503},
				{"/missing/{id}", core.PermissionCheck("limited"), false, 412},
				{"/limited/{id}", core.AllOf(core.PermissionCheck("fields"), core.PermissionCheck("limited")), true, 200},
				{"/choice/{id}", core.AnyOf(core.PermissionCheck("limited"), read), true, 200},
			} {
				p := security.Require("user").Permissions(test.expression).Resource(resolveReport)
				if test.enforce {
					p = p.Enforce(applier)
				}
				h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					target, ok := httpauth.AuthorizedResourceFromContext(r.Context())
					if !ok || target.ID != "42" {
						t.Error("lost route resource", target)
					}
					if test.enforce {
						if target.Attributes["enforced"] != true {
							t.Error("handler preceded enforcement")
						}
						plan, ok := httpauth.EnforcementPlanFromContext(r.Context())
						if !ok || plan.Limit != 5 {
							t.Error("lost mandatory enforcement plan")
						}
						if strings.HasPrefix(test.path, "/limited") && len(plan.FieldDeny) != 1 {
							t.Error("AND lost field constraint")
						}
					}
					w.WriteHeader(200)
				})
				if err := router.register("GET", test.path, p, h); err != nil {
					t.Fatal(err)
				}
				r := httptest.NewRequest("GET", strings.ReplaceAll(test.path, "{id}", "42"), nil)
				r.Header.Set("Authorization", "Bearer user")
				w := httptest.NewRecorder()
				router.ServeHTTP(w, r)
				if w.Code != test.status {
					t.Errorf("%s: got %d want %d", test.path, w.Code, test.status)
				}
			}
		})
	}
}

func TestPolicyRegistrationAndIsolation(t *testing.T) {
	for _, framework := range []string{"http", "chi", "gin"} {
		t.Run(framework, func(t *testing.T) {
			runtime, err := security.New(runtimeConfig())
			if err != nil {
				t.Fatal(err)
			}
			router := adapter(t, framework, runtime)
			h := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
			for _, p := range []policy.Policy{
				{}, security.Require("unknown"), security.Optional("user").Permissions(core.PermissionCheck("read")),
				security.Public().Safe("export"), security.Require("user").Permissions(core.AllOf()),
				security.Require("user").Permissions(core.PermissionCheck("read")),
				security.Require("user").Permissions(core.PermissionCheck("read")).Resource(resolveReport).Safe("export"),
				security.Require("user").StepUp(authn.StepUpRequirement{MaximumAge: -time.Second}),
			} {
				if err := router.register("GET", "/invalid", p, h); err == nil {
					t.Fatal("invalid policy accepted")
				}
				if len(router.routes()) != 0 {
					t.Fatal("failed registration leaked metadata")
				}
			}
			expression := core.AnyOf(core.PermissionCheck("deny"))
			p := security.Require("user").Permissions(expression).Resource(resolveReport)
			expression.Any[0] = core.PermissionCheck("allow")
			if err := router.register("GET", "/immutable", p, h); err != nil {
				t.Fatal(err)
			}
			projection, _ := p.Definition()
			projection.Expression.Any[0] = core.PermissionCheck("allow")
			if err := router.register("GET", "/immutable", security.Public(), h); err == nil {
				t.Fatal("duplicate route weakened authentication")
			}
			r := httptest.NewRequest("GET", "/immutable", nil)
			r.Header.Set("Authorization", "Bearer user")
			w := httptest.NewRecorder()
			router.ServeHTTP(w, r)
			if w.Code != 403 {
				t.Fatal("policy changed after registration", w.Code)
			}
		})
	}
}

func TestPublicAndOptionalMaskInheritedSecurity(t *testing.T) {
	runtime, err := security.New(runtimeConfig())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []policy.Policy{security.Public(), security.Optional("user"), security.Require("user")} {
		wrap, err := runtime.Compile(p)
		if err != nil {
			t.Fatal(err)
		}
		h := wrap(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			d, _ := p.Definition()
			_, identity := httpauth.SecurityContextFromContext(r.Context())
			if identity != (d.Mode == "required") {
				t.Error("inherited identity leaked")
			}
			if _, ok := httpauth.DecisionFromContext(r.Context()); ok {
				t.Error("inherited decision leaked")
			}
			if _, ok := httpauth.AuthorizedResourceFromContext(r.Context()); ok {
				t.Error("inherited resource leaked")
			}
			if _, ok := httpauth.EnforcementPlanFromContext(r.Context()); ok {
				t.Error("inherited enforcement leaked")
			}
		}))
		ctx := httpauth.WithSecurityContext(context.Background(), authn.SecurityContext{Principal: authn.Principal{ID: "outer-admin"}})
		ctx = httpauth.WithDecision(ctx, authorization.Allow("outer", "test"))
		ctx = httpauth.WithAuthorizedResource(ctx, resource.Resource{ID: "secret"})
		ctx = httpauth.WithEnforcementPlan(ctx, authorization.EnforcementPlan{})
		r := httptest.NewRequest("GET", "/", nil).WithContext(ctx)
		d, _ := p.Definition()
		if d.Mode == "required" {
			r.Header.Set("Authorization", "Bearer user")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
	}
}

func TestRuntimeRejectsBrokenConfigurationAndSupportsConcurrentUse(t *testing.T) {
	config := runtimeConfig()
	config.Systems = append(config.Systems, config.Systems[0])
	if _, err := security.New(config); err == nil {
		t.Fatal("duplicate system")
	}
	config = runtimeConfig()
	config.Systems[0].Request.APIKeyHeaderName = "Authorization"
	if _, err := security.New(config); err == nil {
		t.Fatal("credential extraction collision")
	}
	config = runtimeConfig()
	config.Systems[0].CSRF = &httpauth.CSRFConfig{SessionCookieName: "other"}
	if _, err := security.New(config); err == nil {
		t.Fatal("csrf cookie mismatch")
	}
	config = runtimeConfig()
	config.Systems[0].Authorizer = nil
	runtime, err := security.New(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.Compile(security.Require("user").Permissions(core.PermissionCheck("read")).Resource(resolveReport)); err == nil {
		t.Fatal("missing authorizer")
	}
	if _, err := runtime.System("unknown"); !errors.Is(err, accountsystem.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := runtime.Login("unknown"); err == nil {
		t.Fatal("missing login service")
	}
	runtime, err = security.New(runtimeConfig())
	if err != nil {
		t.Fatal(err)
	}
	wrap, err := runtime.Compile(security.Require("user").Permissions(core.PermissionCheck("read")).Resource(resolveReport))
	if err != nil {
		t.Fatal(err)
	}
	h := wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	var workers sync.WaitGroup
	for range 24 {
		workers.Go(func() {
			r := httptest.NewRequest("GET", "/", nil)
			r.Header.Set("Authorization", "Bearer user")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 204 {
				t.Error(w.Code)
			}
		})
	}
	workers.Wait()
}
