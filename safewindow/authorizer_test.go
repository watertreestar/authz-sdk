package safewindow

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	authorization "github.com/watertreestar/authz-sdk/authz"
	"github.com/watertreestar/authz-sdk/middleware/httpauth"
	"github.com/watertreestar/authz-sdk/resource"
)

type baseFunc func(context.Context, authn.SecurityContext, string, resource.Resource) (authorization.Decision, error)

func (f baseFunc) AuthorizeSecurity(ctx context.Context, s authn.SecurityContext, p string, r resource.Resource) (authorization.Decision, error) {
	return f(ctx, s, p, r)
}

func securityForTest(t *testing.T, s Snapshot, a loginstate.Access, now time.Time) authn.SecurityContext {
	t.Helper()
	e, err := loginstate.EvaluateLifecycle(a, s.Login, now)
	if err != nil {
		t.Fatal(err)
	}
	b := a.Binding
	return authn.SecurityContext{Principal: authn.Principal{Type: authn.PrincipalUser, ID: b.SubjectID, TenantID: b.TenantID}, Credential: authn.CredentialContext{CredentialProfile: a.Profile, Issuer: b.Issuer, AppID: b.AppID, ClientID: b.ClientID, SessionID: b.SessionID, RefreshFamilyID: b.FamilyID, TokenID: a.TokenID, ExpiresAt: a.ExpiresAt, Lifecycle: &e, Evidence: []authn.AuthenticationEvidence{{Method: authn.MethodPassword, Assurance: 1, AuthenticatedAt: a.AuthenticatedAt}}}}
}

func TestSafeAuthorizerPreservesBaseDecisionAndUsesCurrentScopedFacts(t *testing.T) {
	s, a, proof, now := fixture(t)
	security := securityForTest(t, s, a, now)
	target := resource.Resource{TenantID: "tenant", AppID: "bank", Kind: "account", ID: "42"}
	base := authorization.Decision{Effect: authorization.EffectModify, Constraints: []authorization.Constraint{authorization.FieldAllow("id"), authorization.Limit(1)}, Source: "base"}
	queries := 0
	gate, err := NewAuthorizer(AuthorizerConfig{Base: baseFunc(func(context.Context, authn.SecurityContext, string, resource.Resource) (authorization.Decision, error) {
		return base, nil
	}), Provider: ProviderFunc(func(_ context.Context, q Query) (Snapshot, error) {
		queries++
		if q.Binding != a.Binding || q.TokenID != a.TokenID || q.Scene != s.Policy.Scene {
			t.Fatal("lost lookup binding", q)
		}
		return s, nil
	}), Scenes: map[string]string{"withdraw": "withdraw"}, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	for _, permission := range []string{" withdraw", "withdraw ", "withdraw\n", ""} {
		if d, err := gate.AuthorizeSecurity(context.Background(), security, permission, target); err == nil || d.Allowed() {
			t.Fatal("noncanonical permission bypassed scene mapping", permission, d, err)
		}
	}
	d, err := gate.AuthorizeSecurity(context.Background(), security, "withdraw", target)
	var challenge *RequiredError
	if !errors.As(err, &challenge) || challenge.Scene != "withdraw" || d.Allowed() || len(d.AuditEvents) != 1 {
		t.Fatal(d, err)
	}
	tr, err := OpenSafe(s, a, proof, now)
	if err != nil {
		t.Fatal(err)
	}
	s.State = tr.State
	d, err = gate.AuthorizeSecurity(context.Background(), security, "withdraw", target)
	if err != nil || !reflect.DeepEqual(d, base) || security.EffectiveAssurance() != 1 {
		t.Fatal("global evidence/constraints changed", d, err)
	}
	s.Login.Session.Revoked = true
	if d, err := gate.AuthorizeSecurity(context.Background(), security, "withdraw", target); err == nil || d.Allowed() {
		t.Fatal("cached authenticated context bypassed logout", d, err)
	}
	s.Login.Session.Revoked = false
	base = authorization.Deny("no permission", "base")
	queries = 0
	if d, err := gate.AuthorizeSecurity(context.Background(), security, "withdraw", target); err != nil || d.Allowed() || queries != 0 {
		t.Fatal("safe window granted permission", d, err)
	}
	base = authorization.Allow("read", "base")
	queries = 0
	if d, err := gate.AuthorizeSecurity(context.Background(), security, "read", target); err != nil || !d.Allowed() || queries != 0 {
		t.Fatal(d, err)
	}
}

func TestSafeAuthorizerDoesNotHideFailuresBehindOR(t *testing.T) {
	s, a, _, now := fixture(t)
	security := securityForTest(t, s, a, now)
	target := resource.Resource{TenantID: "tenant", AppID: "bank", Kind: "account", ID: "42"}
	for _, provider := range []Provider{
		ProviderFunc(func(context.Context, Query) (Snapshot, error) { return Snapshot{}, errors.New("database down") }),
		ProviderFunc(func(context.Context, Query) (Snapshot, error) { bad := s; bad.Policy.Scene = "other"; return bad, nil }),
		ProviderFunc(func(context.Context, Query) (Snapshot, error) { return s, nil }),
	} {
		gate, err := NewAuthorizer(AuthorizerConfig{Base: baseFunc(func(context.Context, authn.SecurityContext, string, resource.Resource) (authorization.Decision, error) {
			return authorization.Allow("ok", "base"), nil
		}), Provider: provider, Scenes: map[string]string{"withdraw": "withdraw"}, Clock: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		checker, err := core.NewAuthorizationChecker(core.AuthorizationCheckerConfig{Authorizer: gate})
		if err != nil {
			t.Fatal(err)
		}
		if d, err := checker.AuthorizeAny(context.Background(), security, target, "withdraw", "read"); err == nil || d.Allowed() {
			t.Fatal("safe/provider failure hidden by OR", d, err)
		}
	}
}

func TestSafeHTTPAdapterRequiresWindowAndConstraintEnforcement(t *testing.T) {
	s, a, proof, now := fixture(t)
	security := securityForTest(t, s, a, now)
	gate, err := NewAuthorizer(AuthorizerConfig{Base: baseFunc(func(context.Context, authn.SecurityContext, string, resource.Resource) (authorization.Decision, error) {
		return authorization.Decision{Effect: authorization.EffectModify, Constraints: []authorization.Constraint{authorization.Limit(1)}}, nil
	}), Provider: ProviderFunc(func(context.Context, Query) (Snapshot, error) { return s, nil }), Scenes: map[string]string{"withdraw": "withdraw"}, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	resolve := func(*http.Request) (resource.Resource, error) {
		return resource.Resource{TenantID: "tenant", AppID: "bank", Kind: "account", ID: "42"}, nil
	}
	called := false
	handler := httpauth.RequireSecurity(gate, "withdraw", resolve, authn.StepUpRequirement{})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	call := func() int {
		r := httptest.NewRequest(http.MethodPost, "/withdraw", nil)
		r = r.WithContext(httpauth.WithSecurityContext(r.Context(), security))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	if status := call(); status != http.StatusUnauthorized || called {
		t.Fatal("missing window accepted", status)
	}
	tr, err := OpenSafe(s, a, proof, now)
	if err != nil {
		t.Fatal(err)
	}
	s.State = tr.State
	if status := call(); status != http.StatusPreconditionFailed || called {
		t.Fatal("lost mandatory data constraints", status)
	}
}
