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
