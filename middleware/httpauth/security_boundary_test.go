package httpauth

import (
	"context"
	"github.com/watertreestar/authz-sdk/authn"
	authorization "github.com/watertreestar/authz-sdk/authz"
	resourcecore "github.com/watertreestar/authz-sdk/resource"
	"net/http"
	"net/http/httptest"
	"testing"
)

type securityOnlyAuthorizer struct{ secure int }

func (a *securityOnlyAuthorizer) AuthorizeSecurity(context.Context, authn.SecurityContext, string, resourcecore.Resource) (authorization.Decision, error) {
	a.secure++
	return authorization.Decision{Effect: authorization.EffectAllow}, nil
}

func TestRequireSecurityRequiresCompleteContext(t *testing.T) {
	security := authn.SecurityContext{Principal: authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "acme"}, Credential: authn.CredentialContext{ScopeUnrestricted: false, Scopes: []string{"read"}}}
	for _, mode := range []string{"missing security", "complete security"} {
		t.Run(mode, func(t *testing.T) {
			a := &securityOnlyAuthorizer{}
			ctx := context.Background()
			if mode == "complete security" {
				ctx = WithSecurityContext(ctx, security)
			}
			called := false
			handler := RequireSecurity(a, "read", func(*http.Request) (resourcecore.Resource, error) {
				return resourcecore.Resource{TenantID: "acme"}, nil
			}, authn.StepUpRequirement{})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest("GET", "/", nil).WithContext(ctx))
			if mode == "complete security" {
				if !called || a.secure != 1 || response.Code != http.StatusOK {
					t.Fatalf("called=%v secure=%d status=%d", called, a.secure, response.Code)
				}
			} else if called || a.secure != 0 || response.Code != http.StatusUnauthorized {
				t.Fatalf("called=%v secure=%d status=%d", called, a.secure, response.Code)
			}
		})
	}
}
