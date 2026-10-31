package httpauth

import (
	"net/http"
	"testing"
	"time"
)

func TestSessionCookiePolicy(t *testing.T) {
	policy := DefaultSessionCookiePolicy("__Host-session")
	cookie, err := NewSessionCookie(policy, "opaque-session", time.Now().Add(time.Hour))
	if err != nil || !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie=%#v err=%v", cookie, err)
	}
	for _, mutate := range []func(*SessionCookiePolicy){
		func(p *SessionCookiePolicy) { p.Secure = false },
		func(p *SessionCookiePolicy) { p.HTTPOnly = false },
		func(p *SessionCookiePolicy) { p.Domain = "example.test" },
		func(p *SessionCookiePolicy) { p.Path = "/app" },
		func(p *SessionCookiePolicy) { p.Name = "bad name" },
	} {
		invalid := policy
		mutate(&invalid)
		if invalid.Validate() == nil {
			t.Fatalf("accepted invalid policy %#v", invalid)
		}
	}
	expired, err := ExpireSessionCookie(policy, time.Now())
	if err != nil || expired.MaxAge != -1 || expired.Value != "" {
		t.Fatalf("expired=%#v err=%v", expired, err)
	}
	for _, sameSite := range []http.SameSite{http.SameSiteStrictMode, http.SameSiteNoneMode} {
		variant := policy
		variant.SameSite = sameSite
		if err := variant.Validate(); err != nil {
			t.Fatalf("same-site %d rejected: %v", sameSite, err)
		}
	}
	invalidSameSite := policy
	invalidSameSite.SameSite = http.SameSiteDefaultMode
	if invalidSameSite.Validate() == nil {
		t.Fatal("default SameSite accepted")
	}
}
