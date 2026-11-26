package httpauth

import (
	"context"
	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	authorization "github.com/watertreestar/authz-sdk/authz"
	resourcecore "github.com/watertreestar/authz-sdk/resource"
)

type contextKey uint8

const (
	securityContextKey contextKey = iota
	decisionContextKey
	auditEventsContextKey
	authorizedResourceContextKey
	enforcementPlanContextKey
)

// WithoutSecurityContext masks identity and authorization results inherited
// from an outer route. Audit context and unrelated application values survive.
func WithoutSecurityContext(ctx context.Context) context.Context {
	for _, key := range []contextKey{securityContextKey, decisionContextKey, authorizedResourceContextKey, enforcementPlanContextKey} {
		ctx = context.WithValue(ctx, key, struct{}{})
	}
	return ctx
}

// WithSecurityContext returns a context containing an isolated authentication
// result.
func WithSecurityContext(ctx context.Context, security authn.SecurityContext) context.Context {
	security = security.Clone()
	return context.WithValue(ctx, securityContextKey, security)
}

// WithAuthorizedResource stores the resource after constraint application.
func WithAuthorizedResource(ctx context.Context, resource resourcecore.Resource) context.Context {
	return context.WithValue(ctx, authorizedResourceContextKey, resource)
}

func AuthorizedResourceFromContext(ctx context.Context) (resourcecore.Resource, bool) {
	resource, ok := ctx.Value(authorizedResourceContextKey).(resourcecore.Resource)
	return resource, ok
}

// WithEnforcementPlan stores an isolated copy of the mandatory repository plan.
func WithEnforcementPlan(ctx context.Context, plan authorization.EnforcementPlan) context.Context {
	return context.WithValue(ctx, enforcementPlanContextKey, plan.Clone())
}

func EnforcementPlanFromContext(ctx context.Context) (authorization.EnforcementPlan, bool) {
	plan, ok := ctx.Value(enforcementPlanContextKey).(authorization.EnforcementPlan)
	return plan.Clone(), ok
}

// SecurityContextFromContext returns an isolated complete authentication
// result. New authorization integrations should use this function.
func SecurityContextFromContext(ctx context.Context) (authn.SecurityContext, bool) {
	security, ok := ctx.Value(securityContextKey).(authn.SecurityContext)
	if !ok {
		return authn.SecurityContext{}, false
	}
	return security.Clone(), true
}

// WithDecision returns a context containing an isolated copy of decision.
func WithDecision(ctx context.Context, decision authorization.Decision) context.Context {
	return context.WithValue(ctx, decisionContextKey, cloneDecision(decision))
}

// DecisionFromContext returns an isolated copy of the authorization decision.
func DecisionFromContext(ctx context.Context) (authorization.Decision, bool) {
	decision, ok := ctx.Value(decisionContextKey).(authorization.Decision)
	if !ok {
		return authorization.Decision{}, false
	}
	return cloneDecision(decision), true
}

func cloneDecision(decision authorization.Decision) authorization.Decision {
	decision.AuditEvents = audit.Clone(decision.AuditEvents)
	decision.Constraints = append([]authorization.Constraint(nil), decision.Constraints...)
	for i := range decision.Constraints {
		attributes := make(map[string]any, len(decision.Constraints[i].Attributes))
		for key, value := range decision.Constraints[i].Attributes {
			attributes[key] = value
		}
		decision.Constraints[i].Attributes = attributes
	}
	return decision
}

func WithAuditEvents(ctx context.Context, events []audit.Event) context.Context {
	return context.WithValue(ctx, auditEventsContextKey, audit.Clone(events))
}
func AuditEventsFromContext(ctx context.Context) ([]audit.Event, bool) {
	events, ok := ctx.Value(auditEventsContextKey).([]audit.Event)
	return audit.Clone(events), ok
}
