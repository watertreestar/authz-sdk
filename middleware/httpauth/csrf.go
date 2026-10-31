package httpauth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"authz-sdk/audit"
	"authz-sdk/sdkerr"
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

type CSRFConfig struct {
	SessionCookieName string
	HeaderName        string
	AllowedOrigins    []string
	Verifier          CSRFTokenVerifier
}

// CSRF protects state-changing requests authenticated by an automatically
// attached session cookie. Header-only authentication remains unaffected.
func CSRF(config CSRFConfig, responders ...ErrorResponder) func(http.Handler) http.Handler {
	responder := chooseResponder(responders)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if safeMethod(request.Method) {
				next.ServeHTTP(writer, request)
				return
			}
			sessionID, present, err := uniqueCookie(request, config.SessionCookieName)
			if err != nil {
				rejectCSRF(writer, request, responder, err)
				return
			}
			if !present {
				next.ServeHTTP(writer, request)
				return
			}
			if config.Verifier == nil || strings.TrimSpace(config.SessionCookieName) == "" {
				rejectCSRF(writer, request, responder, ErrCSRFUnavailable)
				return
			}
			if !validFetchMetadata(request) || !validOrigin(request, config.AllowedOrigins) {
				rejectCSRF(writer, request, responder, ErrCSRFRejected)
				return
			}
			headerName := strings.TrimSpace(config.HeaderName)
			if headerName == "" {
				headerName = "X-CSRF-Token"
			}
			values := request.Header.Values(headerName)
			if len(values) != 1 || strings.TrimSpace(values[0]) == "" {
				rejectCSRF(writer, request, responder, ErrCSRFRejected)
				return
			}
			if err := config.Verifier.VerifyCSRFToken(request.Context(), sessionID, strings.TrimSpace(values[0])); err != nil {
				if errors.Is(err, ErrCSRFUnavailable) || sdkerr.ClassOf(err) == sdkerr.ClassUnavailable {
					rejectCSRF(writer, request, responder, ErrCSRFUnavailable)
					return
				}
				rejectCSRF(writer, request, responder, ErrCSRFRejected)
				return
			}
			next.ServeHTTP(writer, request)
		})
	}
}

func rejectCSRF(writer http.ResponseWriter, request *http.Request, responder ErrorResponder, err error) {
	event := audit.Event{Category: audit.CategoryAuthentication, Action: "csrf.validate", Outcome: audit.OutcomeDenied, Code: sdkerr.CodeOf(err), SourceIP: request.RemoteAddr, UserAgent: request.UserAgent(), At: time.Now()}
	request = request.WithContext(WithAuditEvents(request.Context(), appendAuditEvents(request.Context(), []audit.Event{event})))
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

func validOrigin(request *http.Request, allowed []string) bool {
	values := request.Header.Values("Origin")
	if len(values) != 1 {
		return false
	}
	origin, ok := canonicalOrigin(values[0])
	if !ok {
		return false
	}
	if len(allowed) == 0 {
		scheme := "http"
		if request.TLS != nil {
			scheme = "https"
		}
		return origin == scheme+"://"+strings.ToLower(request.Host)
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
