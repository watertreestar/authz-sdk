package authz

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"authz-sdk/authn"
)

var (
	ErrInvalidSecurityContext = errors.New("invalid security context")
	ErrCredentialScopeDenied  = errors.New("credential scope denied")
	ErrDelegationRequired     = errors.New("delegation is required")
)

// AuthorizationPipeline applies credential boundaries and Actor intersection
// consistently around any existing Authorizer implementation.
type AuthorizationPipeline struct {
	base     Authorizer
	registry *Registry
	now      func() time.Time
}

type AuthorizationPipelineOption func(*AuthorizationPipeline)

// WithAuthorizationClock overrides the clock for deterministic tests.
func WithAuthorizationClock(now func() time.Time) AuthorizationPipelineOption {
	return func(pipeline *AuthorizationPipeline) {
		if now != nil {
			pipeline.now = now
		}
	}
}

func NewAuthorizationPipeline(base Authorizer, registry *Registry, options ...AuthorizationPipelineOption) (*AuthorizationPipeline, error) {
	if base == nil {
		return nil, errors.New("base authorizer is required")
	}
	pipeline := &AuthorizationPipeline{base: base, registry: registry, now: time.Now}
	for _, option := range options {
		if option != nil {
			option(pipeline)
		}
	}
	return pipeline, nil
}

// Authorize keeps the original protocol available for compatibility. New
// integrations should call AuthorizeSecurity through the V2 middleware.
func (p *AuthorizationPipeline) Authorize(ctx context.Context, subject Subject, permission string, resource Resource) (Decision, error) {
	return p.base.Authorize(ctx, subject, permission, resource)
}

func (p *AuthorizationPipeline) AuthorizeSecurity(ctx context.Context, security authn.SecurityContext, permission string, resource Resource) (Decision, error) {
	security = security.Clone()
	permission = strings.TrimSpace(permission)
	if security.Principal.ID == "" || security.Principal.TenantID == "" || permission == "" {
		return Decision{Effect: EffectDeny, Reason: ErrInvalidSecurityContext.Error(), Source: "security"}, nil
	}
	if !security.Credential.ExpiresAt.IsZero() && !p.now().Before(security.Credential.ExpiresAt) {
		return Decision{Effect: EffectDeny, Reason: authn.ErrExpiredCredentials.Error(), Source: "credential"}, nil
	}
	if security.Credential.AudienceBound && len(security.Credential.Audience) == 0 {
		return Decision{Effect: EffectDeny, Reason: authn.ErrAudienceMismatch.Error(), Source: "credential"}, nil
	}
	if security.Credential.ScopeBound && !p.scopeAllows(security.Credential.Scopes, permission) {
		return Decision{Effect: EffectDeny, Reason: ErrCredentialScopeDenied.Error(), Source: "credential.scope"}, nil
	}
	if resource.TenantID != "" && resource.TenantID != security.Principal.TenantID {
		return Decision{Effect: EffectDeny, Reason: authn.ErrTenantBoundary.Error(), Source: "tenant"}, nil
	}

	principal := security.Principal.Clone()
	actor := principal.Actor
	principal.Actor = nil
	subject, err := PrincipalToSubject(principal)
	if err != nil {
		return Decision{}, err
	}
	subjectDecision, err := p.base.Authorize(ctx, subject, permission, resource)
	if err != nil || !subjectDecision.IsAllowed() || actor == nil {
		return subjectDecision, err
	}
	if security.Credential.DelegationID == "" {
		return Decision{Effect: EffectDeny, Reason: ErrDelegationRequired.Error(), Source: "delegation"}, nil
	}
	if actor.TenantID != security.Principal.TenantID {
		return Decision{Effect: EffectDeny, Reason: authn.ErrTenantBoundary.Error(), Source: "actor"}, nil
	}
	actorSubject, err := PrincipalToSubject(actor.Clone())
	if err != nil {
		return Decision{}, err
	}
	actorSubject.Actor = nil
	actorDecision, err := p.base.Authorize(ctx, actorSubject, permission, resource)
	if err != nil {
		return Decision{}, err
	}
	if !actorDecision.IsAllowed() {
		actorDecision.Source = "actor." + actorDecision.Source
		actorDecision.Reason = "delegated actor denied: " + actorDecision.Reason
		return actorDecision, nil
	}
	return intersectDecisions(subjectDecision, actorDecision), nil
}

func (p *AuthorizationPipeline) scopeAllows(scopes []string, permission string) bool {
	for _, scope := range scopes {
		if permissionPatternMatches(scope, permission) {
			return true
		}
	}
	if p.registry == nil || len(scopes) == 0 {
		return false
	}
	expanded, err := p.registry.Expand(scopes...)
	if err != nil {
		return false
	}
	for _, scope := range expanded {
		if permissionPatternMatches(scope, permission) {
			return true
		}
	}
	return false
}

func permissionPatternMatches(pattern, permission string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "*" || pattern == permission {
		return true
	}
	return strings.HasSuffix(pattern, "*") && strings.HasPrefix(permission, strings.TrimSuffix(pattern, "*"))
}

func intersectDecisions(subject, actor Decision) Decision {
	effect := EffectAllow
	if subject.Effect == EffectModify || actor.Effect == EffectModify {
		effect = EffectModify
	}
	constraints := make([]Constraint, 0, len(subject.Constraints)+len(actor.Constraints))
	constraints = append(constraints, subject.Constraints...)
	constraints = append(constraints, actor.Constraints...)
	return Decision{
		Allowed: true, Effect: effect,
		Reason:      "subject and delegated actor allowed",
		Constraints: constraints, Source: fmt.Sprintf("intersection(%s,%s)", subject.Source, actor.Source),
	}
}
