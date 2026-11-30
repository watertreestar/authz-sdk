package httpauth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

// AuthenticationManager is implemented by authn.Manager.
type AuthenticationManager interface {
	Authenticate(ctx context.Context, request authn.AuthRequest) authn.AuthResult
}

// ErrorResponder writes a transport response for a rejected request.
type ErrorResponder func(http.ResponseWriter, *http.Request, int, error)

// Authentication authenticates each request and attaches its Principal.
func Authentication(manager AuthenticationManager, config RequestConfig, responders ...ErrorResponder) func(http.Handler) http.Handler {
	return authentication(manager, config, false, responders...)
}

// OptionalAuthentication allows absence of all configured credentials. A
// malformed, rejected or unavailable credential is never treated as anonymous.
func OptionalAuthentication(manager AuthenticationManager, config RequestConfig, responders ...ErrorResponder) func(http.Handler) http.Handler {
	return authentication(manager, config, true, responders...)
}

func authentication(manager AuthenticationManager, config RequestConfig, optional bool, responders ...ErrorResponder) func(http.Handler) http.Handler {
	responder := chooseResponder(responders)
	now := config.Clock
	if now == nil {
		now = time.Now
	}
	hasSessionCookie := strings.TrimSpace(config.SessionCookieName) != ""
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			request = request.WithContext(WithoutSecurityContext(request.Context()))
			if manager == nil {
				responder(writer, request, http.StatusInternalServerError, sdkerr.ErrInvalidConfiguration)
				return
			}
			if hasSessionCookie {
				ensureVaryCookie(writer.Header())
			}
			authRequest, err := ExtractAuthRequest(request, config)
			if err != nil {
				status := http.StatusInternalServerError
				outcome := audit.OutcomeFailure
				if errors.Is(err, authn.ErrInvalidCredentials) || errors.Is(err, authn.ErrCredentialConflict) {
					status = http.StatusUnauthorized
					outcome = audit.OutcomeDenied
				}
				event := audit.Event{
					SchemaVersion: audit.SchemaVersion,
					Category:      audit.CategoryAuthentication,
					Action:        "authenticate",
					Outcome:       outcome,
					Code:          sdkerr.CodeOf(err),
					TenantID:      config.TenantID,
					Reason:        err.Error(),
					At:            now(),
				}
				request = request.WithContext(WithAuditEvents(request.Context(), enrichAuditEvents(request, []audit.Event{event})))
				responder(writer, request, status, err)
				return
			}
			if optional && len(authRequest.Credentials) == 0 {
				next.ServeHTTP(writer, request)
				return
			}
			result := manager.Authenticate(request.Context(), authRequest)
			request = request.WithContext(WithAuditEvents(request.Context(), enrichAuditEvents(request, result.AuditEvents)))
			if result.Status != authn.AuthAuthenticated {
				status := http.StatusUnauthorized
				if errors.Is(result.Err, authn.ErrAuthenticationUnavailable) {
					status = http.StatusServiceUnavailable
				}
				responder(writer, request, status, result.Err)
				return
			}
			security := result.SecurityContext
			ctx := WithSecurityContext(request.Context(), security)
			next.ServeHTTP(writer, request.WithContext(ctx))
		})
	}
}

func chooseResponder(responders []ErrorResponder) ErrorResponder {
	if len(responders) > 0 && responders[0] != nil {
		return responders[0]
	}
	return func(writer http.ResponseWriter, _ *http.Request, status int, _ error) {
		http.Error(writer, http.StatusText(status), status)
	}
}
