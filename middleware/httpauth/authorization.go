package httpauth

import (
	"context"
	"errors"
	"net/http"
	"time"

	authz "authz-sdk"
	"authz-sdk/audit"
	"authz-sdk/authn"
)

// ResourceResolver builds the authorization resource for a request.
type ResourceResolver func(*http.Request) (authz.Resource, error)

// Require authorizes an authenticated Principal for permission and resource.
func Require(authorizer authz.Authorizer, permission string, resolve ResourceResolver, responders ...ErrorResponder) func(http.Handler) http.Handler {
	responder := chooseResponder(responders)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			principal, ok := PrincipalFromContext(request.Context())
			if !ok {
				responder(writer, request, http.StatusUnauthorized, authz.ErrInvalidTokenIdentity)
				return
			}
			if authorizer == nil || resolve == nil || permission == "" {
				responder(writer, request, http.StatusInternalServerError, errors.New("authorization middleware is not configured"))
				return
			}
			subject, err := authz.PrincipalToSubject(principal)
			if err != nil {
				responder(writer, request, http.StatusInternalServerError, err)
				return
			}
			resource, err := resolve(request)
			if err != nil {
				responder(writer, request, http.StatusInternalServerError, err)
				return
			}
			var decision authz.Decision
			if secureAuthorizer, secure := authorizer.(authz.SecurityAuthorizer); secure {
				if security, found := SecurityContextFromContext(request.Context()); found {
					decision, err = secureAuthorizer.AuthorizeSecurity(request.Context(), security, permission, resource)
				} else {
					decision, err = authorizer.Authorize(request.Context(), subject, permission, resource)
				}
			} else {
				decision, err = authorizer.Authorize(request.Context(), subject, permission, resource)
			}
			if err != nil {
				responder(writer, request, http.StatusInternalServerError, err)
				return
			}
			request = request.WithContext(WithAuditEvents(request.Context(), appendAuditEvents(request.Context(), decision.AuditEvents)))
			if !decision.IsAllowed() {
				responder(writer, request, http.StatusForbidden, errors.New("authorization denied"))
				return
			}
			ctx := WithDecision(request.Context(), decision)
			next.ServeHTTP(writer, request.WithContext(ctx))
		})
	}
}

// RequireSecurity performs Step-up evaluation and V2 authorization using the
// complete SecurityContext. It is an adapter only and does not start a server.
func RequireSecurity(authorizer authz.SecurityAuthorizer, permission string, resolve ResourceResolver, requirement authn.StepUpRequirement, responders ...ErrorResponder) func(http.Handler) http.Handler {
	responder := chooseResponder(responders)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			security, ok := SecurityContextFromContext(request.Context())
			if !ok {
				responder(writer, request, http.StatusUnauthorized, authz.ErrInvalidTokenIdentity)
				return
			}
			if authorizer == nil || resolve == nil || permission == "" {
				responder(writer, request, http.StatusInternalServerError, errors.New("security authorization middleware is not configured"))
				return
			}
			if err := authn.EvaluateStepUp(security, requirement, time.Now()); err != nil {
				status := http.StatusInternalServerError
				if errors.Is(err, authn.ErrStepUpRequired) {
					status = http.StatusUnauthorized
				}
				responder(writer, request, status, err)
				return
			}
			resource, err := resolve(request)
			if err != nil {
				responder(writer, request, http.StatusInternalServerError, err)
				return
			}
			decision, err := authorizer.AuthorizeSecurity(request.Context(), security, permission, resource)
			if err != nil {
				responder(writer, request, http.StatusInternalServerError, err)
				return
			}
			request = request.WithContext(WithAuditEvents(request.Context(), appendAuditEvents(request.Context(), decision.AuditEvents)))
			if !decision.IsAllowed() {
				responder(writer, request, http.StatusForbidden, errors.New("authorization denied"))
				return
			}
			ctx := WithDecision(request.Context(), decision)
			next.ServeHTTP(writer, request.WithContext(ctx))
		})
	}
}

func appendAuditEvents(ctx context.Context, next []audit.Event) []audit.Event {
	current, _ := AuditEventsFromContext(ctx)
	return append(current, next...)
}
