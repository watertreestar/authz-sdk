package httpauth

import (
	"context"
	"errors"
	resourcecore "github.com/watertreestar/authz-sdk/resource"
	"net/http"
	"time"

	authz "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

// ResourceResolver builds the authorization resource for a request.
type ResourceResolver func(*http.Request) (resourcecore.Resource, error)

// RequireSecurityConfig configures step-up and authorization middleware with
// an optional injectable clock (defaults to time.Now).
type RequireSecurityConfig struct {
	Authorizer  authz.SecurityAuthorizer
	Permission  string
	Resolve     ResourceResolver
	Requirement authn.StepUpRequirement
	Applier     authz.EnforcementPlanApplier
	Clock       func() time.Time
	Responder   ErrorResponder
}

// RequireSecurity performs Step-up evaluation and V2 authorization using the
// complete SecurityContext. It is an adapter only and does not start a server.
func RequireSecurity(authorizer authz.SecurityAuthorizer, permission string, resolve ResourceResolver, requirement authn.StepUpRequirement, responders ...ErrorResponder) func(http.Handler) http.Handler {
	return requireSecurity(authorizer, permission, resolve, requirement, nil, nil, nil, responders...)
}

func RequireSecurityWithConstraints(authorizer authz.SecurityAuthorizer, permission string, resolve ResourceResolver, requirement authn.StepUpRequirement, applier authz.ConstraintApplier, responders ...ErrorResponder) func(http.Handler) http.Handler {
	return requireSecurity(authorizer, permission, resolve, requirement, applier, nil, nil, responders...)
}

// RequireSecurityWithEnforcementPlan uses the preferred typed host boundary.
func RequireSecurityWithEnforcementPlan(authorizer authz.SecurityAuthorizer, permission string, resolve ResourceResolver, requirement authn.StepUpRequirement, applier authz.EnforcementPlanApplier, responders ...ErrorResponder) func(http.Handler) http.Handler {
	return requireSecurity(authorizer, permission, resolve, requirement, nil, applier, nil, responders...)
}

// RequireSecurityWithConfig creates authorization middleware using the
// configured clock for step-up evaluation (defaulting to time.Now).
func RequireSecurityWithConfig(config RequireSecurityConfig) func(http.Handler) http.Handler {
	var responders []ErrorResponder
	if config.Responder != nil {
		responders = []ErrorResponder{config.Responder}
	}
	return requireSecurity(config.Authorizer, config.Permission, config.Resolve, config.Requirement, nil, config.Applier, config.Clock, responders...)
}

func requireSecurity(authorizer authz.SecurityAuthorizer, permission string, resolve ResourceResolver, requirement authn.StepUpRequirement, legacy authz.ConstraintApplier, applier authz.EnforcementPlanApplier, clock func() time.Time, responders ...ErrorResponder) func(http.Handler) http.Handler {
	responder := chooseResponder(responders)
	now := clock
	if now == nil {
		now = time.Now
	}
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
			evaluatedAt := now()
			if err := authn.EvaluateStepUp(security, requirement, evaluatedAt); err != nil {
				event := audit.Event{
					SchemaVersion: audit.SchemaVersion,
					Category:      audit.CategoryAuthentication,
					Action:        "step_up.evaluate",
					Outcome:       audit.OutcomeDenied,
					Code:          sdkerr.CodeOf(err),
					TenantID:      security.Principal.TenantID,
					AppID:         security.Credential.AppID,
					Subject:       audit.Identity{Type: string(security.Principal.Type), ID: security.Principal.ID, TenantID: security.Principal.TenantID},
					SessionID:     security.Credential.SessionID,
					CredentialID:  security.Credential.TokenID,
					Assurance:     security.EffectiveAssurance(),
					Reason:        err.Error(),
					At:            evaluatedAt,
				}
				request = request.WithContext(WithAuditEvents(request.Context(), appendAuditEvents(request.Context(), enrichAuditEvents(request, []audit.Event{event}))))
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
			if !decision.Allowed() {
				responder(writer, request, http.StatusForbidden, authz.ErrAuthorizationDenied)
				return
			}
			if decision.RequiresEnforcement() {
				plan, planErr := decision.EnforcementPlan()
				if planErr != nil {
					responder(writer, request, http.StatusInternalServerError, planErr)
					return
				}
				if applier == nil && legacy == nil {
					responder(writer, request, http.StatusPreconditionFailed, authz.ErrConstraintEnforcementRequired)
					return
				}
				if applier != nil {
					resource, err = applier.ApplyEnforcementPlan(request.Context(), resource, plan.Clone())
				} else {
					resource, err = legacy.ApplyConstraints(request.Context(), resource, decision.Constraints)
				}
				if err != nil {
					responder(writer, request, http.StatusInternalServerError, err)
					return
				}
			}
			ctx := WithAuthorizedResource(WithDecision(request.Context(), decision), resource)
			if decision.RequiresEnforcement() {
				plan, _ := decision.EnforcementPlan()
				ctx = WithEnforcementPlan(ctx, plan)
			}
			next.ServeHTTP(writer, request.WithContext(ctx))
		})
	}
}

func appendAuditEvents(ctx context.Context, next []audit.Event) []audit.Event {
	current, _ := AuditEventsFromContext(ctx)
	return append(current, next...)
}
