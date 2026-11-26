package httpauth

import (
	"net/http"
	"strings"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

// ValidateRequestConfig checks static extraction settings before registration.
// Request-dependent resolvers are checked when handling each request.
func ValidateRequestConfig(c RequestConfig) error {
	if c.RequiredAssurance < 0 || c.MaximumAuthenticationAge < 0 {
		return sdkerr.ErrInvalidConfiguration
	}
	if c.SessionCookieName != "" {
		if err := (&http.Cookie{Name: c.SessionCookieName, Value: "check"}).Valid(); err != nil {
			return sdkerr.ErrInvalidConfiguration
		}
	}
	for _, method := range c.RequiredMethods {
		if strings.TrimSpace(string(method)) == "" {
			return sdkerr.ErrInvalidConfiguration
		}
	}
	used := map[string]bool{"authorization": true, "cookie": true}
	add := func(name string) bool {
		if !validHeaderName(name) || used[strings.ToLower(name)] {
			return false
		}
		used[strings.ToLower(name)] = true
		return true
	}
	if c.APIKeyHeaderName != "" && !add(c.APIKeyHeaderName) {
		return sdkerr.ErrInvalidConfiguration
	}
	if c.HMAC != nil {
		h := c.HMAC
		if h.MaxBodyBytes < 0 {
			return sdkerr.ErrInvalidConfiguration
		}
		for _, name := range []string{headerNameOrDefault(h.KeyIDHeader, "X-HMAC-Key-ID"), headerNameOrDefault(h.NonceHeader, "X-HMAC-Nonce"), headerNameOrDefault(h.SignedAtHeader, "X-HMAC-Signed-At"), headerNameOrDefault(h.SignatureHeader, "X-HMAC-Signature")} {
			if !add(name) {
				return sdkerr.ErrInvalidConfiguration
			}
		}
	}
	return nil
}
