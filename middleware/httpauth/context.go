package httpauth

import (
	"context"

	authz "authz-sdk"
	"authz-sdk/authn"
)

type contextKey uint8

const (
	principalContextKey contextKey = iota
	securityContextKey
	decisionContextKey
)

// WithSecurityContext returns a context containing an isolated authentication
// result and also keeps PrincipalFromContext compatible.
func WithSecurityContext(ctx context.Context, security authn.SecurityContext) context.Context {
	security = security.Clone()
	ctx = context.WithValue(ctx, securityContextKey, security)
	return context.WithValue(ctx, principalContextKey, security.Principal.Clone())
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

// WithPrincipal returns a context containing an isolated copy of principal.
func WithPrincipal(ctx context.Context, principal authn.Principal) context.Context {
	return WithSecurityContext(ctx, authn.SecurityContext{Principal: principal.Clone()})
}

// PrincipalFromContext returns an isolated copy of the authenticated principal.
func PrincipalFromContext(ctx context.Context) (authn.Principal, bool) {
	principal, ok := ctx.Value(principalContextKey).(authn.Principal)
	if !ok {
		return authn.Principal{}, false
	}
	return principal.Clone(), true
}

// WithDecision returns a context containing an isolated copy of decision.
func WithDecision(ctx context.Context, decision authz.Decision) context.Context {
	return context.WithValue(ctx, decisionContextKey, cloneDecision(decision))
}

// DecisionFromContext returns an isolated copy of the authorization decision.
func DecisionFromContext(ctx context.Context) (authz.Decision, bool) {
	decision, ok := ctx.Value(decisionContextKey).(authz.Decision)
	if !ok {
		return authz.Decision{}, false
	}
	return cloneDecision(decision), true
}

func cloneDecision(decision authz.Decision) authz.Decision {
	decision.Constraints = append([]authz.Constraint(nil), decision.Constraints...)
	for i := range decision.Constraints {
		attributes := make(map[string]any, len(decision.Constraints[i].Attributes))
		for key, value := range decision.Constraints[i].Attributes {
			attributes[key] = value
		}
		decision.Constraints[i].Attributes = attributes
	}
	return decision
}
