package accountsystem_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/accountsystem"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/middleware/httpauth"
)

// Fixture only: production session storage and revocation are host-owned.
type sessionStore map[string]authn.Session

func (s sessionStore) GetSession(_ context.Context, id string) (authn.Session, error) {
	value, ok := s[id]
	if !ok {
		return authn.Session{}, authn.ErrSessionNotFound
	}
	return value, nil
}

func TestBrowserCanKeepTwoAccountSystemCookies(t *testing.T) {
	store := sessionStore{}
	router := http.NewServeMux()
	for _, name := range []string{"user", "admin"} {
		p := principal(t, name, "1001")
		sec := security(p)
		store[name+"-session"] = authn.Session{
			ID: name + "-session", Principal: p, TenantID: p.TenantID,
			CreatedAt: testNow, LastSeenAt: testNow, AuthenticatedAt: testNow,
			ExpiresAt: testNow.Add(time.Hour), Evidence: sec.Credential.Evidence,
			Scopes: sec.Credential.Scopes, Audience: sec.Credential.Audience,
		}
		authenticator, err := authn.NewSessionAuthenticator(store, authn.WithSessionClock(func() time.Time { return testNow }))
		if err != nil {
			t.Fatal(err)
		}
		s, err := accountsystem.New(accountsystem.Config{Name: name, Authenticators: []authn.Authenticator{authenticator}, Clock: func() time.Time { return testNow }})
		if err != nil {
			t.Fatal(err)
		}
		router.Handle("/"+name, httpauth.Authentication(s, httpauth.RequestConfig{TenantID: "acme", SessionCookieName: name + "_session"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sec, ok := httpauth.SecurityContextFromContext(r.Context())
			if !ok || !sec.Principal.SameIdentity(p) {
				t.Error("wrong identity attached to browser request")
			}
			w.WriteHeader(http.StatusNoContent)
		})))
	}
	call := func(path, userCookie, adminCookie string, want int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if userCookie != "" {
			r.AddCookie(&http.Cookie{Name: "user_session", Value: userCookie})
		}
		if adminCookie != "" {
			r.AddCookie(&http.Cookie{Name: "admin_session", Value: adminCookie})
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s returned %d, want %d", path, w.Code, want)
		}
	}
	call("/user", "user-session", "admin-session", http.StatusNoContent)
	call("/admin", "user-session", "admin-session", http.StatusNoContent)
	call("/admin", "user-session", "", http.StatusUnauthorized)
	call("/admin", "user-session", "user-session", http.StatusUnauthorized)
	call("/user", "admin-session", "admin-session", http.StatusUnauthorized)
	value := store["user-session"]
	value.Revoked = true
	store["user-session"] = value
	call("/user", "user-session", "admin-session", http.StatusUnauthorized)
	call("/admin", "user-session", "admin-session", http.StatusNoContent)
}
