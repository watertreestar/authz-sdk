package httpauth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/watertreestar/authz-sdk/authn"
)

type fakeAuthenticationManager struct {
	result  authn.AuthResult
	request authn.AuthRequest
}

func (m *fakeAuthenticationManager) Authenticate(_ context.Context, request authn.AuthRequest) authn.AuthResult {
	m.request = request
	return m.result
}

func TestAuthenticationSuccess(t *testing.T) {
	manager := &fakeAuthenticationManager{result: authenticatedProof(authn.Principal{Type: authn.PrincipalUser, ID: "u1"}, authn.MethodBearer, 1)}
	called := 0
	handler := Authentication(manager, RequestConfig{ExpectedAudience: "orders"})(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		called++
		principal, ok := SecurityContextFromContext(request.Context())
		if !ok || principal.Principal.ID != "u1" {
			t.Fatalf("principal = %#v, ok = %v", principal, ok)
		}
	}))
	request := httptest.NewRequest("GET", "/", nil)
	request.Header.Set("Authorization", "Bearer token")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if called != 1 || manager.request.ExpectedAudience != "orders" || len(manager.request.Credentials) != 1 {
		t.Fatalf("called=%d request=%#v", called, manager.request)
	}
}

func TestAuthenticationFailuresSkipDownstream(t *testing.T) {
	tests := []struct {
		name    string
		manager AuthenticationManager
		config  RequestConfig
		header  string
		status  int
	}{
		{name: "malformed", manager: &fakeAuthenticationManager{}, header: "Basic x", status: http.StatusUnauthorized},
		{name: "rejected", manager: &fakeAuthenticationManager{result: authn.Rejected(authn.ErrInvalidCredentials)}, status: http.StatusUnauthorized},
		{name: "unavailable", manager: &fakeAuthenticationManager{result: authn.Rejected(authn.ErrAuthenticationUnavailable)}, status: http.StatusServiceUnavailable},
		{name: "resolver", manager: &fakeAuthenticationManager{}, config: RequestConfig{ResolveTenantID: func(*http.Request) (string, error) { return "", errors.New("down") }}, status: http.StatusInternalServerError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			called := 0
			responded := 0
			handler := Authentication(tt.manager, tt.config, func(writer http.ResponseWriter, _ *http.Request, status int, _ error) {
				responded++
				writer.WriteHeader(status)
			})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called++ }))
			request := httptest.NewRequest("GET", "/", nil)
			if tt.header != "" {
				request.Header.Set("Authorization", tt.header)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != tt.status || called != 0 || responded != 1 {
				t.Fatalf("status=%d called=%d responded=%d", response.Code, called, responded)
			}
		})
	}
}

func TestAuthenticationSessionCookieVaryHeader(t *testing.T) {
	okManager := &fakeAuthenticationManager{result: authenticatedProof(authn.Principal{Type: authn.PrincipalUser, ID: "u1"}, authn.MethodSession, 1)}
	rejectManager := &fakeAuthenticationManager{result: authn.Rejected(authn.ErrInvalidCredentials)}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	t.Run("cookie configured adds Vary Cookie on success, failure, and optional anonymous", func(t *testing.T) {
		cfg := RequestConfig{SessionCookieName: "sid"}

		recOK := httptest.NewRecorder()
		reqOK := httptest.NewRequest(http.MethodGet, "/", nil)
		reqOK.AddCookie(&http.Cookie{Name: "sid", Value: "tok"})
		Authentication(okManager, cfg)(next).ServeHTTP(recOK, reqOK)
		if recOK.Code != http.StatusOK || recOK.Header().Get("Vary") != "Cookie" {
			t.Fatalf("authenticated code=%d Vary=%q", recOK.Code, recOK.Header().Get("Vary"))
		}

		recFail := httptest.NewRecorder()
		reqFail := httptest.NewRequest(http.MethodGet, "/", nil)
		reqFail.AddCookie(&http.Cookie{Name: "sid", Value: "bad"})
		Authentication(rejectManager, cfg)(next).ServeHTTP(recFail, reqFail)
		if recFail.Code != http.StatusUnauthorized || recFail.Header().Get("Vary") != "Cookie" {
			t.Fatalf("rejected code=%d Vary=%q", recFail.Code, recFail.Header().Get("Vary"))
		}

		recOpt := httptest.NewRecorder()
		recOpt.Header().Set("Vary", "Origin")
		reqOpt := httptest.NewRequest(http.MethodGet, "/", nil)
		OptionalAuthentication(okManager, cfg)(next).ServeHTTP(recOpt, reqOpt)
		if recOpt.Code != http.StatusOK || recOpt.Header().Get("Vary") != "Origin, Cookie" {
			t.Fatalf("optional code=%d Vary=%q", recOpt.Code, recOpt.Header().Get("Vary"))
		}
	})

	t.Run("without SessionCookieName does not add Vary Cookie", func(t *testing.T) {
		cfg := RequestConfig{ExpectedAudience: "orders", APIKeyHeaderName: "X-API-Key"}

		recAuth := httptest.NewRecorder()
		reqAuth := httptest.NewRequest(http.MethodGet, "/", nil)
		reqAuth.Header.Set("Authorization", "Bearer token")
		Authentication(okManager, cfg)(next).ServeHTTP(recAuth, reqAuth)
		if recAuth.Code != http.StatusOK || recAuth.Header().Get("Vary") != "" {
			t.Fatalf("bearer auth code=%d Vary=%q", recAuth.Code, recAuth.Header().Get("Vary"))
		}

		recOpt := httptest.NewRecorder()
		reqOpt := httptest.NewRequest(http.MethodGet, "/", nil)
		OptionalAuthentication(okManager, cfg)(next).ServeHTTP(recOpt, reqOpt)
		if recOpt.Code != http.StatusOK || recOpt.Header().Get("Vary") != "" {
			t.Fatalf("optional bearer code=%d Vary=%q", recOpt.Code, recOpt.Header().Get("Vary"))
		}
	})
}
