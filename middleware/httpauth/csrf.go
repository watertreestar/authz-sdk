package httpauth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

var (
	ErrCSRFRejected    = sdkerr.New(sdkerr.CodeAuthCSRFRejected, sdkerr.ClassPermissionDenied, "csrf validation failed")
	ErrCSRFUnavailable = sdkerr.New(sdkerr.CodeAuthCSRFUnavailable, sdkerr.ClassUnavailable, "csrf validator unavailable")
)

type CSRFTokenVerifier interface {
	VerifyCSRFToken(context.Context, string, string) error
}

type CSRFTokenVerifierFunc func(context.Context, string, string) error

func (f CSRFTokenVerifierFunc) VerifyCSRFToken(ctx context.Context, sessionID, token string) error {
	return f(ctx, sessionID, token)
}

// CSRFTokenExtractor obtains one unambiguous CSRF token from a request.
// Implementations must reject duplicates instead of choosing one value.
type CSRFTokenExtractor interface {
	ExtractCSRFToken(*http.Request) (string, error)
}

type CSRFTokenExtractorFunc func(*http.Request) (string, error)

func (f CSRFTokenExtractorFunc) ExtractCSRFToken(request *http.Request) (string, error) {
	return f(request)
}

// ExternalOriginResolver returns the externally visible origin for a request.
// It exists for deployments behind a trusted reverse proxy. Implementations
// must validate the immediate peer before using Forwarded or X-Forwarded-*.
type ExternalOriginResolver interface {
	ResolveExternalOrigin(*http.Request) (string, error)
}

type ExternalOriginResolverFunc func(*http.Request) (string, error)

func (f ExternalOriginResolverFunc) ResolveExternalOrigin(request *http.Request) (string, error) {
	return f(request)
}

type CSRFConfig struct {
	SessionCookieName      string
	HeaderName             string // Used by the default HeaderCSRFTokenExtractor.
	AllowedOrigins         []string
	TokenExtractor         CSRFTokenExtractor
	ExternalOriginResolver ExternalOriginResolver
	Verifier               CSRFTokenVerifier
	Clock                  func() time.Time
}

// CSRF protects state-changing requests authenticated by an automatically
// attached session cookie. Header-only authentication remains unaffected.
func CSRF(config CSRFConfig, responders ...ErrorResponder) func(http.Handler) http.Handler {
	responder := chooseResponder(responders)
	now := config.Clock
	if now == nil {
		now = time.Now
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if safeMethod(request.Method) {
				next.ServeHTTP(writer, request)
				return
			}
			sessionID, present, err := uniqueCookie(request, config.SessionCookieName)
			if err != nil {
				rejectCSRF(writer, request, responder, err, now())
				return
			}
			if !present {
				next.ServeHTTP(writer, request)
				return
			}
			if config.Verifier == nil || strings.TrimSpace(config.SessionCookieName) == "" {
				rejectCSRF(writer, request, responder, ErrCSRFUnavailable, now())
				return
			}
			if !validFetchMetadata(request) || !validOrigin(request, config.AllowedOrigins, config.ExternalOriginResolver) {
				rejectCSRF(writer, request, responder, ErrCSRFRejected, now())
				return
			}
			extractor := config.TokenExtractor
			if extractor == nil {
				extractor = HeaderCSRFTokenExtractor{HeaderName: config.HeaderName}
			}
			token, err := extractor.ExtractCSRFToken(request)
			if err != nil || strings.TrimSpace(token) == "" {
				rejectCSRF(writer, request, responder, ErrCSRFRejected, now())
				return
			}
			if err := config.Verifier.VerifyCSRFToken(request.Context(), sessionID, strings.TrimSpace(token)); err != nil {
				if errors.Is(err, ErrCSRFUnavailable) || sdkerr.ClassOf(err) == sdkerr.ClassUnavailable {
					rejectCSRF(writer, request, responder, ErrCSRFUnavailable, now())
					return
				}
				rejectCSRF(writer, request, responder, ErrCSRFRejected, now())
				return
			}
			next.ServeHTTP(writer, request)
		})
	}
}

func rejectCSRF(writer http.ResponseWriter, request *http.Request, responder ErrorResponder, err error, at time.Time) {
	event := audit.Event{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryAuthentication, Action: "csrf.validate", Outcome: audit.OutcomeDenied, Code: sdkerr.CodeOf(err), At: at}
	request = request.WithContext(WithAuditEvents(request.Context(), appendAuditEvents(request.Context(), enrichAuditEvents(request, []audit.Event{event}))))
	status := MapError(err).Status
	responder(writer, request, status, err)
}

func uniqueCookie(request *http.Request, name string) (string, bool, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", false, nil
	}
	values := make([]string, 0, 1)
	for _, cookie := range request.Cookies() {
		if cookie.Name == name {
			values = append(values, cookie.Value)
		}
	}
	if len(values) == 0 {
		return "", false, nil
	}
	if len(values) != 1 || strings.TrimSpace(values[0]) == "" {
		return "", true, ErrCSRFRejected
	}
	return values[0], true, nil
}

func safeMethod(method string) bool {
	return slices.Contains([]string{http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace}, strings.ToUpper(method))
}

func validFetchMetadata(request *http.Request) bool {
	values := request.Header.Values("Sec-Fetch-Site")
	if len(values) > 1 {
		return false
	}
	if len(values) == 0 || strings.TrimSpace(values[0]) == "" {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(values[0])) {
	case "same-origin", "same-site", "none":
		return true
	default:
		return false
	}
}

func validOrigin(request *http.Request, allowed []string, resolver ExternalOriginResolver) bool {
	values := request.Header.Values("Origin")
	if len(values) != 1 {
		return false
	}
	origin, ok := canonicalOrigin(values[0])
	if !ok {
		return false
	}
	if len(allowed) == 0 {
		expected := ""
		if resolver != nil {
			resolved, err := resolver.ResolveExternalOrigin(request)
			if err != nil {
				return false
			}
			expected = resolved
		} else {
			scheme := "http"
			if request.TLS != nil {
				scheme = "https"
			}
			expected = scheme + "://" + request.Host
		}
		normalized, valid := canonicalOrigin(expected)
		return valid && origin == normalized
	}
	for _, candidate := range allowed {
		if normalized, valid := canonicalOrigin(candidate); valid && origin == normalized {
			return true
		}
	}
	return false
}

func canonicalOrigin(value string) (string, bool) {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", false
	}
	return strings.ToLower(parsed.Scheme + "://" + parsed.Host), true
}
