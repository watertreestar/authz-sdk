package httpauth

import (
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

var ErrInvalidSessionCookiePolicy = sdkerr.New(sdkerr.CodeAuthCookieInvalid, sdkerr.ClassInvalidArgument, "invalid session cookie policy")

// SessionCookiePolicy defines the security attributes for an opaque server-side
// session cookie. The SDK constructs headers but never stores the cookie value.
type SessionCookiePolicy struct {
	Name              string
	Path              string
	Domain            string
	Secure            bool
	HTTPOnly          bool
	SameSite          http.SameSite
	MaxAge            int
	SessionOnly       bool
	AllowInsecureHTTP bool
}

func DefaultSessionCookiePolicy(name string) SessionCookiePolicy {
	return SessionCookiePolicy{Name: strings.TrimSpace(name), Path: "/", Secure: true, HTTPOnly: true, SameSite: http.SameSiteLaxMode}
}

func (p SessionCookiePolicy) Validate() error {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" || strings.TrimSpace(p.Path) == "" || (!p.Secure && !p.AllowInsecureHTTP) || !p.HTTPOnly || p.MaxAge < 0 {
		return ErrInvalidSessionCookiePolicy
	}
	if p.SessionOnly && p.MaxAge > 0 {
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
	if strings.HasPrefix(p.Name, "__Secure-") && !p.Secure {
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
	cookie := &http.Cookie{
		Name:     policy.Name,
		Value:    value,
		Path:     policy.Path,
		Domain:   policy.Domain,
		Secure:   policy.Secure,
		HttpOnly: policy.HTTPOnly,
		SameSite: policy.SameSite,
	}
	if !policy.SessionOnly {
		cookie.MaxAge = policy.MaxAge
		cookie.Expires = expiresAt
	}
	if err := cookie.Valid(); err != nil {
		return nil, ErrInvalidSessionCookiePolicy
	}
	return cookie, nil
}

// NewSessionCookieAt constructs a session cookie using an explicit reference
// time so MaxAge and Expires remain aligned when persistent expiration is used.
func NewSessionCookieAt(policy SessionCookiePolicy, value string, now, expiresAt time.Time) (*http.Cookie, error) {
	if err := policy.Validate(); err != nil || strings.TrimSpace(value) == "" {
		return nil, ErrInvalidSessionCookiePolicy
	}
	cookie := &http.Cookie{
		Name:     policy.Name,
		Value:    value,
		Path:     policy.Path,
		Domain:   policy.Domain,
		Secure:   policy.Secure,
		HttpOnly: policy.HTTPOnly,
		SameSite: policy.SameSite,
	}
	if !policy.SessionOnly {
		maxAge := policy.MaxAge
		if !expiresAt.IsZero() {
			if now.IsZero() {
				now = time.Now()
			}
			if !expiresAt.After(now) {
				return nil, ErrInvalidSessionCookiePolicy
			}
			if maxAge == 0 {
				d := expiresAt.Sub(now)
				secs := d / time.Second
				if d%time.Second != 0 {
					secs++
				}
				if secs < 1 {
					secs = 1
				}
				if secs > math.MaxInt {
					secs = math.MaxInt
				}
				maxAge = int(secs)
			}
		}
		cookie.MaxAge = maxAge
		cookie.Expires = expiresAt
	}
	if err := cookie.Valid(); err != nil {
		return nil, ErrInvalidSessionCookiePolicy
	}
	return cookie, nil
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

// WriteSessionCookie validates and writes a session cookie to writer while
// adding anti-caching response headers (Vary: Cookie and
// Cache-Control: no-cache="Set-Cookie").
func WriteSessionCookie(writer http.ResponseWriter, policy SessionCookiePolicy, value string, now, expiresAt time.Time) error {
	if writer == nil {
		return ErrInvalidSessionCookiePolicy
	}
	cookie, err := NewSessionCookieAt(policy, value, now, expiresAt)
	if err != nil {
		return err
	}
	headers := writer.Header()
	ensureVaryCookie(headers)
	ensureNoCacheSetCookie(headers)
	http.SetCookie(writer, cookie)
	return nil
}

// ClearSessionCookie writes an expired session cookie to writer while adding
// anti-caching response headers (Vary: Cookie and
// Cache-Control: no-cache="Set-Cookie").
func ClearSessionCookie(writer http.ResponseWriter, policy SessionCookiePolicy, now time.Time) error {
	if writer == nil {
		return ErrInvalidSessionCookiePolicy
	}
	cookie, err := ExpireSessionCookie(policy, now)
	if err != nil {
		return err
	}
	headers := writer.Header()
	ensureVaryCookie(headers)
	ensureNoCacheSetCookie(headers)
	http.SetCookie(writer, cookie)
	return nil
}

func ensureVaryCookie(headers http.Header) {
	if headers == nil {
		return
	}
	values := headers.Values("Vary")
	existing := make([]string, 0, len(values))
	for _, raw := range values {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		existing = append(existing, trimmed)
		for _, token := range strings.Split(raw, ",") {
			token = strings.TrimSpace(token)
			if token == "*" || strings.EqualFold(token, "Cookie") {
				return
			}
		}
	}
	if len(existing) == 0 {
		headers.Set("Vary", "Cookie")
		return
	}
	headers.Set("Vary", strings.Join(existing, ", ")+", Cookie")
}

func ensureNoCacheSetCookie(headers http.Header) {
	if headers == nil {
		return
	}
	const directive = `no-cache="Set-Cookie"`
	values := headers.Values("Cache-Control")
	existing := make([]string, 0, len(values))
	for _, raw := range values {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		existing = append(existing, trimmed)
		for _, part := range splitHeaderDirectives(raw) {
			name, val, hasVal := strings.Cut(part, "=")
			name = strings.TrimSpace(name)
			if strings.EqualFold(name, "no-store") {
				return
			}
			if strings.EqualFold(name, "no-cache") && hasVal {
				val = strings.TrimSpace(val)
				if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
					val = val[1 : len(val)-1]
				}
				for _, field := range strings.Split(val, ",") {
					if strings.EqualFold(strings.TrimSpace(field), "Set-Cookie") {
						return
					}
				}
			}
		}
	}
	if len(existing) == 0 {
		headers.Set("Cache-Control", directive)
		return
	}
	headers.Set("Cache-Control", strings.Join(existing, ", ")+", "+directive)
}

func splitHeaderDirectives(raw string) []string {
	var parts []string
	start := 0
	inQuotes := false
	escaped := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inQuotes {
			escaped = true
			continue
		}
		if c == '"' {
			inQuotes = !inQuotes
			continue
		}
		if c == ',' && !inQuotes {
			if part := strings.TrimSpace(raw[start:i]); part != "" {
				parts = append(parts, part)
			}
			start = i + 1
		}
	}
	if part := strings.TrimSpace(raw[start:]); part != "" {
		parts = append(parts, part)
	}
	return parts
}
