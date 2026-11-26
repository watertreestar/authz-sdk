package security_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/accountsystem"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	chiauth "github.com/watertreestar/authz-sdk/middleware/chi"
	ginauth "github.com/watertreestar/authz-sdk/middleware/gin"
	"github.com/watertreestar/authz-sdk/middleware/httpauth"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/safewindow"
	"github.com/watertreestar/authz-sdk/security"

	ginframework "github.com/gin-gonic/gin"
	chiframework "github.com/go-chi/chi/v5"
)

type sessionStore map[string]authn.Session

func (s sessionStore) GetSession(_ context.Context, id string) (authn.Session, error) {
	if value, ok := s[id]; ok {
		return value, nil
	}
	return authn.Session{}, authn.ErrSessionNotFound
}

func TestAssembledCookieCSRFAndAccountIsolation(t *testing.T) {
	for _, framework := range []string{"http", "chi", "gin"} {
		t.Run(framework, func(t *testing.T) {
			config := runtimeConfig()
			for i, name := range []string{"user", "admin"} {
				id, _ := accountsystem.SubjectID(name, "123")
				store := sessionStore{name + "-session": {ID: name + "-session", Principal: authn.Principal{Type: authn.PrincipalUser, ID: id, TenantID: "tenant"}, TenantID: "tenant", CreatedAt: now.Add(-time.Minute), LastSeenAt: now, AuthenticatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour), Evidence: []authn.AuthenticationEvidence{{Method: authn.MethodPassword, Assurance: 1, AuthenticatedAt: now.Add(-time.Minute)}}}}
				a, err := authn.NewSessionAuthenticator(store, authn.WithSessionClock(func() time.Time { return now }))
				if err != nil {
					t.Fatal(err)
				}
				config.Systems[i].Authenticators = []authn.Authenticator{a}
				config.Systems[i].Request.SessionCookieName = name + "_session"
				config.Systems[i].CSRF = &httpauth.CSRFConfig{Verifier: httpauth.CSRFTokenVerifierFunc(func(_ context.Context, session, token string) error {
					if session != name+"-session" || token != "valid" {
						return httpauth.ErrCSRFRejected
					}
					return nil
				})}
			}
			runtime, err := security.New(config)
			if err != nil {
				t.Fatal(err)
			}
			router := adapter(t, framework, runtime)
			for _, system := range []string{"user", "admin"} {
				if err := router.register("POST", "/"+system, security.Require(system), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })); err != nil {
					t.Fatal(err)
				}
			}
			for _, test := range []struct {
				path, user, admin, csrf, origin string
				want                            int
			}{
				{"/user", "user-session", "admin-session", "valid", "https://sdk.example", 204},
				{"/admin", "user-session", "admin-session", "valid", "https://sdk.example", 204},
				{"/admin", "user-session", "", "valid", "https://sdk.example", 401},
				{"/admin", "user-session", "user-session", "valid", "https://sdk.example", 401},
				{"/user", "user-session", "", "", "https://sdk.example", 403},
				{"/user", "user-session", "", "valid", "https://evil.example", 403},
			} {
				r := httptest.NewRequest("POST", "https://sdk.example"+test.path, nil)
				if test.user != "" {
					r.AddCookie(&http.Cookie{Name: "user_session", Value: test.user})
				}
				if test.admin != "" {
					r.AddCookie(&http.Cookie{Name: "admin_session", Value: test.admin})
				}
				r.Header.Set("X-CSRF-Token", test.csrf)
				r.Header.Set("Origin", test.origin)
				w := httptest.NewRecorder()
				router.ServeHTTP(w, r)
				if w.Code != test.want {
					t.Errorf("%+v returned %d", test, w.Code)
				}
			}
			config.Systems[0].CSRF = nil
			runtime, err = security.New(config)
			if err != nil {
				t.Fatal(err)
			}
			wrap, err := runtime.Compile(security.Require("user"))
			if err != nil {
				t.Fatal(err)
			}
			h := wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("cookie write accepted without verifier") }))
			r := httptest.NewRequest("POST", "https://sdk.example/user", nil)
			r.AddCookie(&http.Cookie{Name: "user_session", Value: "user-session"})
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 503 {
				t.Fatal("missing csrf verifier was ignored", w.Code)
			}
		})
	}
}

type strictCredentials struct{ security authn.SecurityContext }

func (strictCredentials) Name() string             { return "strict-test" }
func (strictCredentials) Method() authn.AuthMethod { return authn.MethodBearer }
func (a strictCredentials) Authenticate(_ context.Context, r authn.AuthRequest) authn.AuthResult {
	if len(r.Credentials) == 1 && r.Credentials[0].Value == "strict" {
		return authn.AuthenticatedContext(a.security)
	}
	return authn.Rejected(authn.ErrInvalidCredentials)
}

func safeFixture(t *testing.T) (safewindow.Snapshot, loginstate.Access, safewindow.VerificationProof, authn.SecurityContext) {
	t.Helper()
	id, _ := accountsystem.SubjectID("user", "123")
	b := loginstate.Binding{SchemaVersion: loginstate.SchemaVersion, Issuer: "https://issuer.example", TenantID: "tenant", SubjectType: "user", SubjectID: id, AppID: "reports", ClientID: "web", SessionID: "session", FamilyID: "family", AuthVersion: 1}
	start := now.Add(-time.Hour)
	a := loginstate.Access{Profile: loginstate.UserSessionProfile, Binding: b, TokenID: "access", IssuedAt: now.Add(-time.Minute), NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(5 * time.Minute), AuthenticatedAt: start, Methods: []string{"password"}, Assurance: 1, Scopes: []string{"read"}, Audience: []string{"reports"}}
	s := safewindow.Snapshot{State: safewindow.State{Binding: b}, Policy: safewindow.Policy{Issuer: b.Issuer, TenantID: b.TenantID, AppID: b.AppID, ClientID: b.ClientID, Scene: "export", Version: 1, Enabled: true, WindowTTL: 15 * time.Minute, ProofMaxAge: 2 * time.Minute, MinimumAssurance: 2, RequiredMethods: []authn.AuthMethod{authn.MethodTOTP}}, Login: loginstate.Snapshot{
		Token:    loginstate.TokenRecord{Access: a.Clone(), Kind: "access_token", Version: 1},
		Session:  loginstate.SessionRoot{Binding: b, Version: 1, PlatformClass: "web", CreatedAt: start, LastSeenAt: now, AuthenticatedAt: start, ExpiresAt: now.Add(2 * time.Hour), AbsoluteExpiresAt: now.Add(2 * time.Hour)},
		Family:   loginstate.FamilyRoot{Binding: b, Version: 1, CreatedAt: start, ExpiresAt: now.Add(2 * time.Hour)},
		Security: loginstate.SecurityState{Scope: b.Scope(), AppID: b.AppID, ClientID: b.ClientID, AccountEnabled: true, ClientEnabled: true, AppEnabled: true, UserSessionAllowed: true, AuthVersion: 1, AccountVersion: 1, ClientPolicyVersion: 1},
		Policy:   loginstate.Policy{SessionIdleTTL: 30 * time.Minute},
	}}
	proof := safewindow.VerificationProof{ID: "verified-proof", Version: 1, Binding: b, Scene: "export", PolicyVersion: 1, VerifiedAt: now.Add(-10 * time.Second), ExpiresAt: now.Add(time.Minute), Evidence: []authn.AuthenticationEvidence{{Method: authn.MethodTOTP, VerificationID: "consumed-challenge", Assurance: 2, AuthenticatedAt: now.Add(-10 * time.Second)}}}
	evaluation, err := loginstate.EvaluateLifecycle(a, s.Login, now)
	if err != nil {
		t.Fatal(err)
	}
	sec := authn.SecurityContext{Principal: authn.Principal{Type: authn.PrincipalUser, ID: id, TenantID: b.TenantID}, Credential: authn.CredentialContext{CredentialProfile: a.Profile, Issuer: b.Issuer, AppID: b.AppID, ClientID: b.ClientID, SessionID: b.SessionID, RefreshFamilyID: b.FamilyID, TokenID: a.TokenID, ExpiresAt: a.ExpiresAt, Lifecycle: &evaluation, Evidence: []authn.AuthenticationEvidence{{Method: authn.MethodPassword, Assurance: 1, AuthenticatedAt: start}}}}
	return s, a, proof, sec
}

func TestRouteSafeWindowAcrossFrameworks(t *testing.T) {
	for _, framework := range []string{"http", "chi", "gin"} {
		t.Run(framework, func(t *testing.T) {
			snapshot, access, proof, sec := safeFixture(t)
			config := runtimeConfig()
			config.Systems[0].Authenticators = []authn.Authenticator{strictCredentials{sec}}
			var providerErr error
			config.Systems[0].SafeWindows = safewindow.ProviderFunc(func(_ context.Context, q safewindow.Query) (safewindow.Snapshot, error) {
				if q.Binding != access.Binding || q.TokenID != access.TokenID || q.Scene != "export" {
					t.Error("lost safe binding", q)
				}
				return snapshot, providerErr
			})
			runtime, err := security.New(config)
			if err != nil {
				t.Fatal(err)
			}
			router := adapter(t, framework, runtime)
			p := security.Require("user").Permissions(core.AnyOf(core.PermissionCheck("deny"), core.PermissionCheck("read"))).Resource(resolveReport).Safe("export")
			if err := router.register("GET", "/export/{id}", p, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				current, _ := httpauth.SecurityContextFromContext(r.Context())
				if current.EffectiveAssurance() != 1 {
					t.Error("safe raised global assurance")
				}
				w.WriteHeader(204)
			})); err != nil {
				t.Fatal(err)
			}
			call := func(want int) {
				t.Helper()
				r := httptest.NewRequest("GET", "/export/42", nil)
				r.Header.Set("Authorization", "Bearer strict")
				w := httptest.NewRecorder()
				router.ServeHTTP(w, r)
				if w.Code != want {
					t.Fatalf("status %d want %d", w.Code, want)
				}
			}
			call(401)
			opened, err := safewindow.OpenSafe(snapshot, access, proof, now)
			if err != nil {
				t.Fatal(err)
			}
			snapshot.State = opened.State
			call(204)
			providerErr = errors.New("storage unavailable")
			call(503)
			providerErr = nil
			snapshot.Login.Session.Revoked = true
			call(401)
			snapshot.Login.Session.Revoked = false
			closed, err := safewindow.CloseSafe(snapshot, access, now)
			if err != nil {
				t.Fatal(err)
			}
			snapshot.State = closed.State
			call(401)
		})
	}
}

func TestNativeGroupsExposeUnifiedPathValues(t *testing.T) {
	runtime, err := security.New(runtimeConfig())
	if err != nil {
		t.Fatal(err)
	}
	p := security.Require("user").Permissions(core.PermissionCheck("read")).Resource(func(r *http.Request) (resource.Resource, error) {
		return resource.Resource{Kind: "report", ID: r.PathValue("id"), TenantID: r.PathValue("tenant")}, nil
	})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target, _ := httpauth.AuthorizedResourceFromContext(r.Context())
		if target.TenantID != "tenant" || target.ID != "42" {
			t.Error(target)
		}
		w.WriteHeader(204)
	})
	chi := chiframework.NewRouter()
	chi.Route("/api/{tenant}", func(sub chiframework.Router) {
		routes, err := chiauth.Bind(sub, runtime)
		if err != nil {
			t.Fatal(err)
		}
		if err := routes.GET("/reports/{id}", p, h); err != nil {
			t.Fatal(err)
		}
	})
	ginframework.SetMode(ginframework.TestMode)
	gin := ginframework.New()
	routes, err := ginauth.Bind(gin.Group("/api/:tenant"), runtime)
	if err != nil {
		t.Fatal(err)
	}
	if err := routes.GET("/reports/:id", p, func(c *ginframework.Context) { h.ServeHTTP(c.Writer, c.Request) }); err != nil {
		t.Fatal(err)
	}
	if routes.Routes()[0].Path != "/api/:tenant/reports/:id" {
		t.Fatal("group metadata missing prefix")
	}
	for _, handler := range []http.Handler{chi, gin} {
		r := httptest.NewRequest("GET", "/api/tenant/reports/42", nil)
		r.Header.Set("Authorization", "Bearer user")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != 204 {
			t.Fatal(w.Code)
		}
	}
}

func TestChiRejectsNativeOverwriteAndRenamedParameters(t *testing.T) {
	runtime, err := security.New(runtimeConfig())
	if err != nil {
		t.Fatal(err)
	}
	router := chiframework.NewRouter()
	first, _ := chiauth.Bind(router, runtime)
	second, _ := chiauth.Bind(router, runtime)
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	if err := first.GET("/reports/{id}", security.Require("admin"), h); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/reports/{id}", "/reports/{name}"} {
		if err := second.GET(path, security.Public(), h); err == nil {
			t.Fatal("native route overwritten", path)
		}
	}
	if len(second.Routes()) != 0 {
		t.Fatal("failed route metadata survived")
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest("GET", "/reports/42", nil))
	if w.Code != 401 {
		t.Fatal("original authentication lost", w.Code)
	}
}
