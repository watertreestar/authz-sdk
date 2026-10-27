package httpauth

import (
	"context"
	"errors"
	"net/http"
	"time"

	authz "authz-sdk"
	"authz-sdk/audit"
	"authz-sdk/authn"
	"authz-sdk/sdkerr"
)

// ResourceResolver builds the authorization resource for a request.
type ResourceResolver func(*http.Request) (authz.Resource, error)

// Require authorizes an authenticated Principal for permission and resource.
func Require(authorizer authz.Authorizer, permission string, resolve ResourceResolver, responders ...ErrorResponder) func(http.Handler) http.Handler {
	return require(authorizer, permission, resolve, nil, responders...)
}

// RequireWithConstraints authorizes a request and requires the supplied host
// adapter to apply every Modify constraint before the business Handler runs.
func RequireWithConstraints(authorizer authz.Authorizer, permission string, resolve ResourceResolver, applier authz.ConstraintApplier, responders ...ErrorResponder) func(http.Handler) http.Handler {
	return require(authorizer, permission, resolve, applier, responders...)
}

func require(authorizer authz.Authorizer, permission string, resolve ResourceResolver, applier authz.ConstraintApplier, responders ...ErrorResponder) func(http.Handler) http.Handler {
	responder := chooseResponder(responders)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			principal, ok := PrincipalFromContext(request.Context())
			if !ok {
				responder(writer, request, http.StatusUnauthorized, authz.ErrInvalidTokenIdentity)
				return
			}
			if authorizer == nil || resolve == nil || permission == "" {
				responder(writer, request, http.StatusInternalServerError, sdkerr.ErrInvalidConfiguration)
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
			request = request.WithContext(WithAuditEvents(request.Context(), appendAuditEvents(request.Context(), enrichAuditEvents(request, decision.AuditEvents))))
			if err != nil {
				responder(writer, request, MapError(err).Status, err)
				return
			}
			if !decision.IsAllowed() {
				responder(writer, request, http.StatusForbidden, authz.ErrAuthorizationDenied)
				return
			}
			if decision.RequiresEnforcement() {
				if applier == nil {
					responder(writer, request, http.StatusPreconditionFailed, authz.ErrConstraintEnforcementRequired)
					return
				}
				resource, err = applier.ApplyConstraints(request.Context(), resource, decision.Constraints)
				if err != nil {
					responder(writer, request, http.StatusInternalServerError, err)
					return
				}
			}
			ctx := WithAuthorizedResource(WithDecision(request.Context(), decision), resource)
			next.ServeHTTP(writer, request.WithContext(ctx))
		})
	}
}

// RequireSecurity performs Step-up evaluation and V2 authorization using the
// complete SecurityContext. It is an adapter only and does not start a server.
func RequireSecurity(authorizer authz.SecurityAuthorizer, permission string, resolve ResourceResolver, requirement authn.StepUpRequirement, responders ...ErrorResponder) func(http.Handler) http.Handler {
	return requireSecurity(authorizer, permission, resolve, requirement, nil, responders...)
}

func RequireSecurityWithConstraints(authorizer authz.SecurityAuthorizer, permission string, resolve ResourceResolver, requirement authn.StepUpRequirement, applier authz.ConstraintApplier, responders ...ErrorResponder) func(http.Handler) http.Handler {
	return requireSecurity(authorizer, permission, resolve, requirement, applier, responders...)
}

func requireSecurity(authorizer authz.SecurityAuthorizer, permission string, resolve ResourceResolver, requirement authn.StepUpRequirement, applier authz.ConstraintApplier, responders ...ErrorResponder) func(http.Handler) http.Handler {
	responder := chooseResponder(responders)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			security, ok := SecurityContextFromContext(request.Context())
			if !ok {
				responder(writer, request, http.StatusUnauthorized, authz.ErrInvalidTokenIdentity)
				return
			}
			if authorizer == nil || resolve == nil || permission == "" {
				responder(writer, request, http.StatusInternalServerError, sdkerr.ErrInvalidConfiguration)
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
			request = request.WithContext(WithAuditEvents(request.Context(), appendAuditEvents(request.Context(), enrichAuditEvents(request, decision.AuditEvents))))
			if err != nil {
				responder(writer, request, MapError(err).Status, err)
				return
			}
			if !decision.IsAllowed() {
				responder(writer, request, http.StatusForbidden, authz.ErrAuthorizationDenied)
				return
			}
			if decision.RequiresEnforcement() {
				if applier == nil {
					responder(writer, request, http.StatusPreconditionFailed, authz.ErrConstraintEnforcementRequired)
					return
				}
				resource, err = applier.ApplyConstraints(request.Context(), resource, decision.Constraints)
				if err != nil {
					responder(writer, request, http.StatusInternalServerError, err)
					return
				}
			}
			ctx := WithAuthorizedResource(WithDecision(request.Context(), decision), resource)
			next.ServeHTTP(writer, request.WithContext(ctx))
		})
	}
}

func appendAuditEvents(ctx context.Context, next []audit.Event) []audit.Event {
	current, _ := AuditEventsFromContext(ctx)
	return append(current, next...)
}
