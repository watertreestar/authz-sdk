package httpauth

import (
	"net/http"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

var ErrInvalidSessionCookiePolicy = sdkerr.New(sdkerr.CodeAuthCookieInvalid, sdkerr.ClassInvalidArgument, "invalid session cookie policy")

// SessionCookiePolicy defines the security attributes for an opaque server-side
// session cookie. The SDK constructs headers but never stores the cookie value.
type SessionCookiePolicy struct {
	Name     string
	Path     string
	Domain   string
	Secure   bool
	HTTPOnly bool
	SameSite http.SameSite
	MaxAge   int
}

func DefaultSessionCookiePolicy(name string) SessionCookiePolicy {
	return SessionCookiePolicy{Name: strings.TrimSpace(name), Path: "/", Secure: true, HTTPOnly: true, SameSite: http.SameSiteLaxMode}
}

func (p SessionCookiePolicy) Validate() error {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" || strings.TrimSpace(p.Path) == "" || !p.Secure || !p.HTTPOnly || p.MaxAge < 0 {
		return ErrInvalidSessionCookiePolicy
	}
	switch p.SameSite {
	case http.SameSiteLaxMode, http.SameSiteStrictMode, http.SameSiteNoneMode:
	default:
		return ErrInvalidSessionCookiePolicy
	}
	if p.SameSite == http.SameSiteNoneMode && !p.Secure {
		return ErrInvalidSessionCookiePolicy
	}
	if strings.HasPrefix(p.Name, "__Host-") && (p.Domain != "" || p.Path != "/" || !p.Secure) {
		return ErrInvalidSessionCookiePolicy
	}
	probe := &http.Cookie{Name: p.Name, Value: "value", Path: p.Path, Domain: p.Domain, Secure: p.Secure, HttpOnly: p.HTTPOnly, SameSite: p.SameSite}
	if err := probe.Valid(); err != nil {
		return ErrInvalidSessionCookiePolicy
	}
	return nil
}

func NewSessionCookie(policy SessionCookiePolicy, value string, expiresAt time.Time) (*http.Cookie, error) {
	if err := policy.Validate(); err != nil || strings.TrimSpace(value) == "" {
		return nil, ErrInvalidSessionCookiePolicy
	}
	return &http.Cookie{Name: policy.Name, Value: value, Path: policy.Path, Domain: policy.Domain, Secure: policy.Secure, HttpOnly: policy.HTTPOnly, SameSite: policy.SameSite, MaxAge: policy.MaxAge, Expires: expiresAt}, nil
}

func ExpireSessionCookie(policy SessionCookiePolicy, now time.Time) (*http.Cookie, error) {
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now()
	}
	return &http.Cookie{Name: policy.Name, Value: "", Path: policy.Path, Domain: policy.Domain, Secure: policy.Secure, HttpOnly: policy.HTTPOnly, SameSite: policy.SameSite, MaxAge: -1, Expires: now.Add(-time.Hour)}, nil
}
