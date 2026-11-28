package httpauth

import (
	"context"
	"errors"
	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	authorization "github.com/watertreestar/authz-sdk/authz"
	resourcecore "github.com/watertreestar/authz-sdk/resource"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type fakeSecurityAuthorizer struct {
	decision authorization.Decision
	err      error
	calls    int
}

type fakeConstraintApplier struct {
	called int
	err    error
}

func (a *fakeConstraintApplier) ApplyConstraints(_ context.Context, resource resourcecore.Resource, constraints []authorization.Constraint) (resourcecore.Resource, error) {
	a.called++
	if a.err != nil {
		return resourcecore.Resource{}, a.err
	}
	if resource.Attributes == nil {
		resource.Attributes = map[string]any{}
	}
	resource.Attributes["constraints_applied"] = "true"
	return resource, nil
}

func (a *fakeSecurityAuthorizer) AuthorizeSecurity(context.Context, authn.SecurityContext, string, resourcecore.Resource) (authorization.Decision, error) {
	a.calls++
	return a.decision, a.err
}

func TestRequireSecurityStepUpAndAuthorization(t *testing.T) {
	now := time.Now()
	resolve := func(*http.Request) (resourcecore.Resource, error) { return resourcecore.Resource{TenantID: "t1"}, nil }
	security := authn.SecurityContext{
		Principal: authn.Principal{Type: authn.PrincipalUser, ID: "u1", TenantID: "t1"},
		Credential: authn.CredentialContext{Evidence: []authn.AuthenticationEvidence{
			{Method: authn.MethodPassword, Assurance: 1, AuthenticatedAt: now},
		}},
	}

	t.Run("Step-up不足返回401", func(t *testing.T) {
		authorizer := &fakeSecurityAuthorizer{decision: authorization.Decision{Effect: authorization.EffectAllow}}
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
		authorizer := &fakeSecurityAuthorizer{decision: authorization.Decision{Effect: authorization.EffectDeny}}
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

func TestRequireSecurityPreservesAuditEventsOnError(t *testing.T) {
	security := authn.SecurityContext{Principal: authn.Principal{Type: authn.PrincipalUser, ID: "u1", TenantID: "t1"}}
	authorizer := &fakeSecurityAuthorizer{err: errors.New("backend unavailable"), decision: authorization.Decision{AuditEvents: []audit.Event{{Category: audit.CategoryAuthorization, Action: "authorize", Outcome: audit.OutcomeFailure, At: time.Now()}}}}
	seen := false
	responder := func(writer http.ResponseWriter, request *http.Request, status int, _ error) {
		events, ok := AuditEventsFromContext(request.Context())
		seen = ok && len(events) == 1
		writer.WriteHeader(status)
	}
	handler := RequireSecurity(authorizer, "read", func(*http.Request) (resourcecore.Resource, error) { return resourcecore.Resource{}, nil }, authn.StepUpRequirement{}, responder)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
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

func TestRequireSecurityWithConfigInjectableClock(t *testing.T) {
	base := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	current := base.Add(4 * time.Minute)
	authorizer := &fakeSecurityAuthorizer{decision: authorization.Decision{Effect: authorization.EffectAllow}}
	security := authn.SecurityContext{
		Principal: authn.Principal{Type: authn.PrincipalUser, ID: "u1", TenantID: "t1"},
		Credential: authn.CredentialContext{Evidence: []authn.AuthenticationEvidence{
			{Method: authn.MethodPassword, Assurance: 1, AuthenticatedAt: base},
		}},
	}
	var rejectedEvents []audit.Event
	handler := RequireSecurityWithConfig(RequireSecurityConfig{
		Authorizer: authorizer,
		Permission: "order:cancel",
		Resolve: func(*http.Request) (resourcecore.Resource, error) {
			return resourcecore.Resource{TenantID: "t1", Kind: "order", ID: "o1"}, nil
		},
		Requirement: authn.StepUpRequirement{MaximumAge: 5 * time.Minute},
		Clock:       func() time.Time { return current },
		Responder: func(w http.ResponseWriter, r *http.Request, status int, _ error) {
			rejectedEvents, _ = AuditEventsFromContext(r.Context())
			w.WriteHeader(status)
		},
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	// Within MaximumAge according to injected clock -> allowed.
	req := httptest.NewRequest(http.MethodPost, "/orders/o1/cancel", nil)
	req = req.WithContext(WithSecurityContext(req.Context(), security))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent || authorizer.calls != 1 {
		t.Fatalf("within clock window: status=%d calls=%d", w.Code, authorizer.calls)
	}

	// Advance injected clock past MaximumAge -> rejected with 401 and step_up.evaluate audit event stamped at current.
	current = base.Add(6 * time.Minute)
	req = httptest.NewRequest(http.MethodPost, "/orders/o1/cancel", nil)
	req.Header.Set("X-Request-ID", "clock-req-1")
	req = req.WithContext(WithSecurityContext(req.Context(), security))
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized || authorizer.calls != 1 {
		t.Fatalf("expired clock window: status=%d calls=%d", w.Code, authorizer.calls)
	}
	if len(rejectedEvents) != 1 || rejectedEvents[0].Action != "step_up.evaluate" || rejectedEvents[0].RequestID != "clock-req-1" || !rejectedEvents[0].At.Equal(current) {
		t.Fatalf("unexpected step-up audit events: %+v", rejectedEvents)
	}
}
