package security_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/accountsystem"
	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/middleware/httpauth"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/security"
	"github.com/watertreestar/authz-sdk/security/policy"
)

type hostCtxKey string

func TestStaticResourceImmutableAndValidation(t *testing.T) {
	for _, bad := range []policy.Policy{
		security.Require("user").Permissions(core.PermissionCheck("read")).StaticResource(resource.Resource{}),
		security.Require("user").Permissions(core.PermissionCheck("read")).StaticResource(resource.Resource{Kind: "   "}),
		security.Require("user").Permissions(core.PermissionCheck("read")).StaticResource(resource.Resource{Kind: "bad\nkind"}),
		security.Require("user").Permissions(core.PermissionCheck("read")).StaticResource(resource.Resource{Kind: "role", ID: "static"}).StaticResource(resource.Resource{Kind: "role", ID: "other"}),
		security.Require("user").Permissions(core.PermissionCheck("read")).Resource(resolveReport).StaticResource(resource.Resource{Kind: "role", ID: "static"}),
		security.Require("user").Permissions(core.PermissionCheck("read")).StaticResource(resource.Resource{Kind: "role", ID: "static"}).Resource(resolveReport),
	} {
		if _, err := bad.Definition(); err == nil {
			t.Fatal("invalid or repeated static resource accepted")
		}
	}

	input := resource.Resource{
		TenantID: "tenant",
		AppID:    "admin-web",
		Kind:     "role",
		ID:       "static",
		Attributes: map[string]any{
			"tags":   []string{"a", "b"},
			"nested": map[string]any{"k": "v"},
		},
	}
	p := security.Require("user").Permissions(core.PermissionCheck("read")).StaticResource(input)
	// Mutating the caller's resource after declaration must not leak into policy.
	input.Attributes["tags"].([]string)[0] = "mutated"
	input.Attributes["nested"].(map[string]any)["k"] = "tampered"
	input.Attributes["extra"] = "injected"

	runtime, err := security.New(runtimeConfig())
	if err != nil {
		t.Fatal(err)
	}
	wrap, err := runtime.Compile(p)
	if err != nil {
		t.Fatal(err)
	}

	callCount := 0
	h := wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		got, ok := httpauth.AuthorizedResourceFromContext(r.Context())
		if !ok {
			t.Fatal("missing authorized resource")
		}
		if got.Kind != "role" || got.ID != "static" || got.AppID != "admin-web" {
			t.Fatalf("unexpected static resource: %+v", got)
		}
		tags := got.Attributes["tags"].([]string)
		nested := got.Attributes["nested"].(map[string]any)
		if !slices.Equal(tags, []string{"a", "b"}) || nested["k"] != "v" || got.Attributes["extra"] != nil {
			t.Fatalf("static resource mutated across calls: %+v", got.Attributes)
		}
		// Mutate the per-request resource; the next request must still see clean state.
		tags[0] = "request-mutated"
		nested["k"] = "request-mutated"
		got.Attributes["extra"] = "request-injected"
		w.WriteHeader(http.StatusNoContent)
	}))

	for range 2 {
		req := httptest.NewRequest(http.MethodGet, "/roles", nil)
		req.Header.Set("Authorization", "Bearer user")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusNoContent {
			t.Fatalf("status=%d", w.Code)
		}
	}
	if callCount != 2 {
		t.Fatalf("callCount=%d", callCount)
	}
}

func TestOnAuthenticatedContextPropagationAndTamperProtection(t *testing.T) {
	const actorKey hostCtxKey = "local_actor"

	t.Run("propagates host context before CSRF, ResourceResolver and handler", func(t *testing.T) {
		config := runtimeConfig()
		id, _ := accountsystem.SubjectID("user", "123")
		store := sessionStore{"user-session": {
			ID: "user-session", Principal: authn.Principal{Type: authn.PrincipalUser, ID: id, TenantID: "tenant"},
			TenantID: "tenant", CreatedAt: now.Add(-time.Minute), LastSeenAt: now, AuthenticatedAt: now.Add(-time.Minute),
			ExpiresAt: now.Add(time.Hour), Evidence: []authn.AuthenticationEvidence{{Method: authn.MethodPassword, Assurance: 1, AuthenticatedAt: now.Add(-time.Minute)}},
		}}
		sessionAuth, err := authn.NewSessionAuthenticator(store, authn.WithSessionClock(func() time.Time { return now }))
		if err != nil {
			t.Fatal(err)
		}
		order := []string{}
		config.Systems[0].Authenticators = []authn.Authenticator{sessionAuth}
		config.Systems[0].Request.SessionCookieName = "user_session"
		config.Systems[0].CSRF = &httpauth.CSRFConfig{
			Verifier: httpauth.CSRFTokenVerifierFunc(func(ctx context.Context, _, token string) error {
				order = append(order, "csrf")
				if ctx.Value(actorKey) != "local-123" {
					t.Errorf("CSRF missed OnAuthenticated value: %v", ctx.Value(actorKey))
				}
				if token != "valid-csrf" {
					return httpauth.ErrCSRFRejected
				}
				return nil
			}),
		}
		hookCalls := 0
		config.Systems[0].OnAuthenticated = func(ctx context.Context, sec authn.SecurityContext) context.Context {
			hookCalls++
			order = append(order, "on_authenticated")
			// Attempt to tamper with the SecurityContext copy AND strip/forge context values.
			sec.Principal.ID = "forged-admin"
			sec.Credential.ScopeUnrestricted = true
			tampered := httpauth.WithoutSecurityContext(ctx)
			tampered = httpauth.WithSecurityContext(tampered, authn.SecurityContext{Principal: authn.Principal{ID: "forged-admin"}})
			return context.WithValue(tampered, actorKey, "local-123")
		}

		runtime, err := security.New(config)
		if err != nil {
			t.Fatal(err)
		}
		p := security.Require("user").
			Permissions(core.PermissionCheck("read")).
			Resource(func(r *http.Request) (resource.Resource, error) {
				order = append(order, "resolver")
				if r.Context().Value(actorKey) != "local-123" {
					t.Errorf("ResourceResolver missed host context value: %v", r.Context().Value(actorKey))
				}
				sec, ok := httpauth.SecurityContextFromContext(r.Context())
				if !ok || sec.Principal.ID != id || sec.Credential.ScopeUnrestricted {
					t.Errorf("SecurityContext tampered in ResourceResolver: ok=%v sec=%+v", ok, sec)
				}
				return resource.Resource{TenantID: "tenant", AppID: "portal", Kind: "report", ID: "r1"}, nil
			})
		wrap, err := runtime.Compile(p)
		if err != nil {
			t.Fatal(err)
		}
		h := wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			order = append(order, "handler")
			if r.Context().Value(actorKey) != "local-123" {
				t.Errorf("handler missed host context value: %v", r.Context().Value(actorKey))
			}
			sec, ok := httpauth.SecurityContextFromContext(r.Context())
			if !ok || sec.Principal.ID != id || sec.Credential.ScopeUnrestricted {
				t.Errorf("SecurityContext tampered in handler: ok=%v sec=%+v", ok, sec)
			}
			events, hasEvents := httpauth.AuditEventsFromContext(r.Context())
			if !hasEvents || len(events) < 2 {
				t.Errorf("audit events lost after OnAuthenticated: %+v", events)
			}
			w.WriteHeader(http.StatusNoContent)
		}))

		req := httptest.NewRequest(http.MethodPost, "https://sdk.example/reports", nil)
		req.AddCookie(&http.Cookie{Name: "user_session", Value: "user-session"})
		req.Header.Set("Origin", "https://sdk.example")
		req.Header.Set("X-CSRF-Token", "valid-csrf")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusNoContent {
			t.Fatalf("status=%d", w.Code)
		}
		if hookCalls != 1 || !slices.Equal(order, []string{"on_authenticated", "csrf", "resolver", "handler"}) {
			t.Fatalf("hookCalls=%d order=%v", hookCalls, order)
		}

		// Failed authentication must NOT call OnAuthenticated.
		badReq := httptest.NewRequest(http.MethodPost, "https://sdk.example/reports", nil)
		badReq.AddCookie(&http.Cookie{Name: "user_session", Value: "missing"})
		badW := httptest.NewRecorder()
		h.ServeHTTP(badW, badReq)
		if badW.Code != http.StatusUnauthorized || hookCalls != 1 {
			t.Fatalf("failed auth status=%d hookCalls=%d", badW.Code, hookCalls)
		}
	})

	t.Run("nil return keeps original context and Optional anonymous skips callback", func(t *testing.T) {
		config := runtimeConfig()
		calls := 0
		config.Systems[0].OnAuthenticated = func(context.Context, authn.SecurityContext) context.Context {
			calls++
			return nil
		}
		runtime, err := security.New(config)
		if err != nil {
			t.Fatal(err)
		}
		wrap, err := runtime.Compile(security.Optional("user"))
		if err != nil {
			t.Fatal(err)
		}
		h := wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		// Anonymous request skips OnAuthenticated.
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/opt", nil))
		if w.Code != http.StatusOK || calls != 0 {
			t.Fatalf("anonymous status=%d calls=%d", w.Code, calls)
		}
		// Authenticated request calls OnAuthenticated once even when returning nil.
		req := httptest.NewRequest(http.MethodGet, "/opt", nil)
		req.Header.Set("Authorization", "Bearer user")
		w = httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusOK || calls != 1 {
			t.Fatalf("auth status=%d calls=%d", w.Code, calls)
		}
	})
}

func TestOnAuditCovers200_401_403_StepUpAndCSRF(t *testing.T) {
	var captured [][]audit.Event
	var responderEvents []audit.Event

	config := runtimeConfig()
	id, _ := accountsystem.SubjectID("user", "123")
	const secretCookie = "secret-session-cookie-value-999"
	const secretCSRF = "secret-csrf-token-value-888"
	store := sessionStore{secretCookie: {
		ID: secretCookie, Principal: authn.Principal{Type: authn.PrincipalUser, ID: id, TenantID: "tenant"},
		TenantID: "tenant", CreatedAt: now.Add(-time.Minute), LastSeenAt: now, AuthenticatedAt: now.Add(-time.Minute),
		ExpiresAt: now.Add(time.Hour), Evidence: []authn.AuthenticationEvidence{{Method: authn.MethodPassword, Assurance: 1, AuthenticatedAt: now.Add(-time.Minute)}},
	}}
	sessionAuth, err := authn.NewSessionAuthenticator(store, authn.WithSessionClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	config.Systems[0].Authenticators = []authn.Authenticator{testCredentials{}, sessionAuth}
	config.Systems[0].Request.SessionCookieName = "user_session"
	config.Systems[0].CSRF = &httpauth.CSRFConfig{
		Verifier: httpauth.CSRFTokenVerifierFunc(func(_ context.Context, _, token string) error {
			if token != secretCSRF {
				return httpauth.ErrCSRFRejected
			}
			return nil
		}),
	}
	config.OnAudit = func(_ *http.Request, events []audit.Event) {
		copied := audit.Clone(events)
		captured = append(captured, copied)
		// Mutate the callback slice to ensure SDK context events remain isolated.
		if len(events) > 0 {
			events[0].Action = "mutated-by-callback"
		}
	}
	config.ErrorResponder = func(w http.ResponseWriter, r *http.Request, status int, _ error) {
		responderEvents, _ = httpauth.AuditEventsFromContext(r.Context())
		w.WriteHeader(status)
	}

	runtime, err := security.New(config)
	if err != nil {
		t.Fatal(err)
	}
	router := adapter(t, "http", runtime)
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		events, _ := httpauth.AuditEventsFromContext(r.Context())
		if len(events) == 0 || events[0].Action == "mutated-by-callback" {
			t.Errorf("OnAudit mutation leaked into handler: %+v", events)
		}
		w.WriteHeader(http.StatusOK)
	})

	if err := router.register(http.MethodGet, "/allow", security.Require("user").Permissions(core.PermissionCheck("read")).StaticResource(resource.Resource{TenantID: "tenant", AppID: "portal", Kind: "report", ID: "r1"}), okHandler); err != nil {
		t.Fatal(err)
	}
	if err := router.register(http.MethodGet, "/deny", security.Require("user").Permissions(core.PermissionCheck("deny")).StaticResource(resource.Resource{TenantID: "tenant", AppID: "portal", Kind: "report", ID: "r1"}), okHandler); err != nil {
		t.Fatal(err)
	}
	if err := router.register(http.MethodGet, "/stepup", security.Require("user").StepUp(authn.StepUpRequirement{MinimumAssurance: 2}), okHandler); err != nil {
		t.Fatal(err)
	}
	if err := router.register(http.MethodPost, "/write", security.Require("user").Permissions(core.PermissionCheck("read")).StaticResource(resource.Resource{TenantID: "tenant", AppID: "portal", Kind: "report", ID: "r1"}), okHandler); err != nil {
		t.Fatal(err)
	}

	assertNoSecrets := func(t *testing.T, events []audit.Event) {
		t.Helper()
		raw, err := json.Marshal(events)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		for _, secret := range []string{"Bearer bad-secret-token", secretCSRF} {
			if strings.Contains(text, secret) {
				t.Fatalf("secret leaked in audit events: %s", text)
			}
		}
		for _, ev := range events {
			if err := ev.Validate(); err != nil {
				t.Fatalf("invalid audit event %+v: %v", ev, err)
			}
			if ev.RequestID != "req-123" || ev.SourceIP != "192.0.2.10" {
				t.Fatalf("event not enriched with request metadata: %+v", ev)
			}
		}
	}

	call := func(method, path string, setup func(*http.Request)) int {
		captured = nil
		responderEvents = nil
		req := httptest.NewRequest(method, "https://sdk.example"+path, nil)
		req.RemoteAddr = "192.0.2.10:54321"
		req.Header.Set("X-Request-ID", "req-123")
		req.Header.Set("User-Agent", "test-agent")
		if setup != nil {
			setup(req)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w.Code
	}

	// 1. 200 OK: auth + authz success events delivered once.
	if code := call(http.MethodGet, "/allow", func(r *http.Request) { r.Header.Set("Authorization", "Bearer user") }); code != http.StatusOK {
		t.Fatalf("200 case got %d", code)
	}
	if len(captured) != 1 || len(captured[0]) != 2 || captured[0][0].Category != audit.CategoryAuthentication || captured[0][1].Category != audit.CategoryAuthorization || captured[0][1].Outcome != audit.OutcomeSuccess {
		t.Fatalf("200 events=%+v", captured)
	}
	assertNoSecrets(t, captured[0])

	// 2. 401 Auth denied: invalid bearer credential.
	if code := call(http.MethodGet, "/allow", func(r *http.Request) { r.Header.Set("Authorization", "Bearer bad-secret-token") }); code != http.StatusUnauthorized {
		t.Fatalf("401 case got %d", code)
	}
	if len(captured) != 1 || len(captured[0]) != 1 || captured[0][0].Category != audit.CategoryAuthentication || captured[0][0].Outcome != audit.OutcomeDenied {
		t.Fatalf("401 events=%+v", captured)
	}
	if len(responderEvents) != 1 || responderEvents[0].Action == "mutated-by-callback" {
		t.Fatalf("OnAudit mutation leaked into responder: %+v", responderEvents)
	}
	assertNoSecrets(t, captured[0])

	// 3. 401 Step-up denied: auth success + step_up.evaluate denied with runtime clock.
	if code := call(http.MethodGet, "/stepup", func(r *http.Request) { r.Header.Set("Authorization", "Bearer user") }); code != http.StatusUnauthorized {
		t.Fatalf("step-up case got %d", code)
	}
	if len(captured) != 1 || len(captured[0]) != 2 || captured[0][1].Action != "step_up.evaluate" || captured[0][1].Outcome != audit.OutcomeDenied || !captured[0][1].At.Equal(now) {
		t.Fatalf("step-up events=%+v", captured)
	}
	assertNoSecrets(t, captured[0])

	// 4. 403 Authorization denied: auth success + authorize denied.
	if code := call(http.MethodGet, "/deny", func(r *http.Request) { r.Header.Set("Authorization", "Bearer user") }); code != http.StatusForbidden {
		t.Fatalf("403 authz case got %d", code)
	}
	if len(captured) != 1 || len(captured[0]) != 2 || captured[0][1].Category != audit.CategoryAuthorization || captured[0][1].Outcome != audit.OutcomeDenied {
		t.Fatalf("403 authz events=%+v", captured)
	}
	assertNoSecrets(t, captured[0])

	// 5. 403 CSRF rejected: auth success + csrf.validate denied, no CSRF token leaked.
	if code := call(http.MethodPost, "/write", func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: "user_session", Value: secretCookie})
		r.Header.Set("Origin", "https://sdk.example")
		r.Header.Set("X-CSRF-Token", "wrong-csrf")
	}); code != http.StatusForbidden {
		t.Fatalf("403 CSRF case got %d", code)
	}
	if len(captured) != 1 || len(captured[0]) != 2 || captured[0][1].Action != "csrf.validate" || captured[0][1].Outcome != audit.OutcomeDenied || !captured[0][1].At.Equal(now) {
		t.Fatalf("403 CSRF events=%+v", captured)
	}
	assertNoSecrets(t, captured[0])

	// 6. ExtractAuthRequest failure (duplicate Authorization header) uses injected clock in OnAudit.
	if code := call(http.MethodGet, "/allow", func(r *http.Request) {
		r.Header.Add("Authorization", "Bearer user")
		r.Header.Add("Authorization", "Bearer admin")
	}); code != http.StatusUnauthorized {
		t.Fatalf("duplicate auth header got %d", code)
	}
	if len(captured) != 1 || len(captured[0]) != 1 || captured[0][0].Category != audit.CategoryAuthentication || captured[0][0].Outcome != audit.OutcomeDenied || !captured[0][0].At.Equal(now) {
		t.Fatalf("ExtractAuthRequest failure events=%+v", captured)
	}
	assertNoSecrets(t, captured[0])

	// 7. Composite AllOf / AnyOf expressions populate deterministic Permission summary in fallback audit event.
	if err := router.register(http.MethodGet, "/all-expr", security.Require("user").Permissions(core.AllOf(core.PermissionCheck("read"), core.PermissionCheck("write"))).StaticResource(resource.Resource{TenantID: "tenant", AppID: "portal", Kind: "report", ID: "r1"}), okHandler); err != nil {
		t.Fatal(err)
	}
	if err := router.register(http.MethodGet, "/any-expr", security.Require("user").Permissions(core.AnyOf(core.PermissionCheck("deny"), core.PermissionCheck("read"))).StaticResource(resource.Resource{TenantID: "tenant", AppID: "portal", Kind: "report", ID: "r1"}), okHandler); err != nil {
		t.Fatal(err)
	}
	if code := call(http.MethodGet, "/all-expr", func(r *http.Request) { r.Header.Set("Authorization", "Bearer user") }); code != http.StatusOK {
		t.Fatalf("all-expr got %d", code)
	}
	if len(captured) != 1 || len(captured[0]) != 2 || captured[0][1].Permission != "all(read,write)" {
		t.Fatalf("all-expr audit events=%+v", captured)
	}
	assertNoSecrets(t, captured[0])

	if code := call(http.MethodGet, "/any-expr", func(r *http.Request) { r.Header.Set("Authorization", "Bearer user") }); code != http.StatusOK {
		t.Fatalf("any-expr got %d", code)
	}
	if len(captured) != 1 || len(captured[0]) != 2 || captured[0][1].Permission != "any(deny,read)" {
		t.Fatalf("any-expr audit events=%+v", captured)
	}
	assertNoSecrets(t, captured[0])
}
