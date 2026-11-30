package httpauth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSessionCookiePolicy(t *testing.T) {
	policy := DefaultSessionCookiePolicy("__Host-session")
	if !policy.Secure || policy.AllowInsecureHTTP || !policy.HTTPOnly {
		t.Fatalf("unexpected default policy: %#v", policy)
	}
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

func TestSessionCookiePolicyAllowInsecureHTTPAndRedLines(t *testing.T) {
	for _, sameSite := range []http.SameSite{http.SameSiteLaxMode, http.SameSiteStrictMode} {
		dev := DefaultSessionCookiePolicy("dev_session")
		dev.Secure = false
		dev.AllowInsecureHTTP = true
		dev.SameSite = sameSite
		if err := dev.Validate(); err != nil {
			t.Fatalf("expected insecure dev cookie with SameSite=%d to pass, got %v", sameSite, err)
		}
	}

	rejected := []struct {
		name   string
		policy SessionCookiePolicy
	}{
		{
			name: "samesite none without secure",
			policy: SessionCookiePolicy{
				Name: "dev_session", Path: "/", Secure: false, AllowInsecureHTTP: true, HTTPOnly: true, SameSite: http.SameSiteNoneMode,
			},
		},
		{
			name: "__Host- prefix without secure",
			policy: SessionCookiePolicy{
				Name: "__Host-session", Path: "/", Secure: false, AllowInsecureHTTP: true, HTTPOnly: true, SameSite: http.SameSiteLaxMode,
			},
		},
		{
			name: "__Secure- prefix without secure",
			policy: SessionCookiePolicy{
				Name: "__Secure-session", Path: "/", Secure: false, AllowInsecureHTTP: true, HTTPOnly: true, SameSite: http.SameSiteLaxMode,
			},
		},
		{
			name: "httponly false even with allow insecure",
			policy: SessionCookiePolicy{
				Name: "dev_session", Path: "/", Secure: false, AllowInsecureHTTP: true, HTTPOnly: false, SameSite: http.SameSiteLaxMode,
			},
		},
	}
	for _, tt := range rejected {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.policy.Validate(); !errors.Is(err, ErrInvalidSessionCookiePolicy) {
				t.Fatalf("got err=%v, want ErrInvalidSessionCookiePolicy", err)
			}
		})
	}
}

func TestSessionCookieSessionOnlyAndNewSessionCookieAt(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("session only omits expires and max-age", func(t *testing.T) {
		p := DefaultSessionCookiePolicy("__Host-sid")
		p.SessionOnly = true
		for _, c := range []*http.Cookie{
			mustCookie(t, func() (*http.Cookie, error) { return NewSessionCookie(p, "tok1", now.Add(time.Hour)) }),
			mustCookie(t, func() (*http.Cookie, error) { return NewSessionCookieAt(p, "tok1", now, now.Add(time.Hour)) }),
		} {
			if c.MaxAge != 0 || !c.Expires.IsZero() {
				t.Fatalf("expected session-only cookie without MaxAge/Expires, got %#v", c)
			}
		}
		invalid := p
		invalid.MaxAge = 60
		if err := invalid.Validate(); !errors.Is(err, ErrInvalidSessionCookiePolicy) {
			t.Fatalf("expected SessionOnly with MaxAge>0 rejected, got %v", err)
		}
	})

	t.Run("NewSessionCookieAt aligns MaxAge and rejects expired", func(t *testing.T) {
		p := DefaultSessionCookiePolicy("__Host-sid")
		c, err := NewSessionCookieAt(p, "tok1", now, now.Add(1500*time.Millisecond))
		if err != nil {
			t.Fatal(err)
		}
		if c.MaxAge != 2 || !c.Expires.Equal(now.Add(1500*time.Millisecond)) {
			t.Fatalf("unexpected MaxAge/Expires: %#v", c)
		}

		cSubSec, err := NewSessionCookieAt(p, "tok1", now, now.Add(10*time.Millisecond))
		if err != nil || cSubSec.MaxAge != 1 {
			t.Fatalf("expected ceil to 1s, got cookie=%#v err=%v", cSubSec, err)
		}

		cExact, err := NewSessionCookieAt(p, "tok1", now, now.Add(time.Hour))
		if err != nil || cExact.MaxAge != 3600 {
			t.Fatalf("expected MaxAge=3600, got cookie=%#v err=%v", cExact, err)
		}

		for _, badExp := range []time.Time{now, now.Add(-time.Second)} {
			if _, err := NewSessionCookieAt(p, "tok1", now, badExp); !errors.Is(err, ErrInvalidSessionCookiePolicy) {
				t.Fatalf("expected expiresAt=%v <= now rejected, got %v", badExp, err)
			}
		}
	})
}

func TestWriteAndClearSessionCookieHeaders(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	policy := DefaultSessionCookiePolicy("__Host-sid")

	if err := WriteSessionCookie(nil, policy, "tok1", now, now.Add(time.Hour)); !errors.Is(err, ErrInvalidSessionCookiePolicy) {
		t.Fatalf("expected nil writer error, got %v", err)
	}
	if err := ClearSessionCookie(nil, policy, now); !errors.Is(err, ErrInvalidSessionCookiePolicy) {
		t.Fatalf("expected nil writer error, got %v", err)
	}

	t.Run("write and clear set anti-caching headers without duplicates", func(t *testing.T) {
		rec := httptest.NewRecorder()
		if err := WriteSessionCookie(rec, policy, "tok1", now, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if err := WriteSessionCookie(rec, policy, "tok2", now, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if got := rec.Header().Get("Vary"); got != "Cookie" {
			t.Fatalf("Vary = %q, want %q", got, "Cookie")
		}
		if got := rec.Header().Get("Cache-Control"); got != `no-cache="Set-Cookie"` {
			t.Fatalf("Cache-Control = %q", got)
		}
		cookies := rec.Result().Cookies()
		if len(cookies) != 2 || cookies[0].Value != "tok1" || cookies[1].Value != "tok2" || cookies[0].MaxAge != 3600 {
			t.Fatalf("unexpected cookies: %#v", cookies)
		}

		clearRec := httptest.NewRecorder()
		if err := ClearSessionCookie(clearRec, policy, now); err != nil {
			t.Fatal(err)
		}
		if got := clearRec.Header().Get("Vary"); got != "Cookie" {
			t.Fatalf("clear Vary = %q", got)
		}
		if got := clearRec.Header().Get("Cache-Control"); got != `no-cache="Set-Cookie"` {
			t.Fatalf("clear Cache-Control = %q", got)
		}
		cleared := clearRec.Result().Cookies()
		if len(cleared) != 1 || cleared[0].MaxAge != -1 || cleared[0].Value != "" {
			t.Fatalf("unexpected cleared cookie: %#v", cleared)
		}
	})

	t.Run("preserves no-store, merges private, and respects existing Vary", func(t *testing.T) {
		noStoreRec := httptest.NewRecorder()
		noStoreRec.Header().Set("Cache-Control", "private, no-store")
		noStoreRec.Header().Set("Vary", "*")
		if err := WriteSessionCookie(noStoreRec, policy, "tok1", now, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if got := noStoreRec.Header().Get("Cache-Control"); got != "private, no-store" {
			t.Fatalf("no-store overwritten: %q", got)
		}
		if got := noStoreRec.Header().Get("Vary"); got != "*" {
			t.Fatalf("Vary=* modified: %q", got)
		}

		privateRec := httptest.NewRecorder()
		privateRec.Header().Set("Cache-Control", "private, max-age=60")
		privateRec.Header().Set("Vary", "Accept-Encoding")
		if err := WriteSessionCookie(privateRec, policy, "tok1", now, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if got := privateRec.Header().Get("Cache-Control"); got != `private, max-age=60, no-cache="Set-Cookie"` {
			t.Fatalf("Cache-Control = %q", got)
		}
		if got := privateRec.Header().Get("Vary"); got != "Accept-Encoding, Cookie" {
			t.Fatalf("Vary = %q", got)
		}

		alreadyRec := httptest.NewRecorder()
		alreadyRec.Header().Set("Cache-Control", `private, no-cache="Authorization, Set-Cookie"`)
		alreadyRec.Header().Set("Vary", "Origin, cookie")
		if err := WriteSessionCookie(alreadyRec, policy, "tok1", now, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if got := alreadyRec.Header().Get("Cache-Control"); got != `private, no-cache="Authorization, Set-Cookie"` {
			t.Fatalf("existing no-cache duplicated: %q", got)
		}
		if got := alreadyRec.Header().Get("Vary"); strings.Count(strings.ToLower(got), "cookie") != 1 {
			t.Fatalf("existing Vary duplicated: %q", got)
		}
	})

	t.Run("invalid policy does not mutate headers", func(t *testing.T) {
		rec := httptest.NewRecorder()
		bad := policy
		bad.Secure = false
		if err := WriteSessionCookie(rec, bad, "tok1", now, now.Add(time.Hour)); !errors.Is(err, ErrInvalidSessionCookiePolicy) {
			t.Fatalf("got err=%v", err)
		}
		if len(rec.Header()) != 0 {
			t.Fatalf("headers mutated on error: %#v", rec.Header())
		}
	})
}

func mustCookie(t *testing.T, fn func() (*http.Cookie, error)) *http.Cookie {
	t.Helper()
	c, err := fn()
	if err != nil {
		t.Fatal(err)
	}
	return c
}
