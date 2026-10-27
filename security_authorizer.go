package authz

import (
	"context"
	"fmt"
	"strings"
	"time"

	"authz-sdk/audit"
	"authz-sdk/authn"
	authorization "authz-sdk/authz"
	"authz-sdk/sdkerr"
)

var (
	ErrInvalidSecurityContext = sdkerr.New(sdkerr.CodeAuthInvalidCredentials, sdkerr.ClassUnauthenticated, "invalid security context")
	ErrCredentialScopeDenied  = sdkerr.New(sdkerr.CodeAuthorizationDenied, sdkerr.ClassPermissionDenied, "credential scope denied")
	ErrDelegationRequired     = sdkerr.New(sdkerr.CodeDelegationDenied, sdkerr.ClassPermissionDenied, "delegation is required")
)

// AuthorizationPipeline applies credential boundaries and Actor intersection
// consistently around any existing Authorizer implementation.
type AuthorizationPipeline struct {
	base        Authorizer
	registry    *Registry
	delegation  DelegationAccessValidator
	audience    func(string, Resource) string
	constraints *authorization.ConstraintRegistry
	now         func() time.Time
}

func WithAuthorizationConstraintRegistry(registry *authorization.ConstraintRegistry) AuthorizationPipelineOption {
	return func(pipeline *AuthorizationPipeline) { pipeline.constraints = registry }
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

func WithDelegationAccessValidator(validator DelegationAccessValidator) AuthorizationPipelineOption {
	return func(pipeline *AuthorizationPipeline) { pipeline.delegation = validator }
}

// WithAuthorizationAudienceResolver resolves the target service audience from
// an authorization request. The default uses Resource.AppID.
func WithAuthorizationAudienceResolver(resolve func(string, Resource) string) AuthorizationPipelineOption {
	return func(pipeline *AuthorizationPipeline) {
		if resolve != nil {
			pipeline.audience = resolve
		}
	}
}

func NewAuthorizationPipeline(base Authorizer, registry *Registry, options ...AuthorizationPipelineOption) (*AuthorizationPipeline, error) {
	if base == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	pipeline := &AuthorizationPipeline{
		base: base, registry: registry, now: time.Now,
		audience: func(_ string, resource Resource) string { return strings.TrimSpace(resource.AppID) },
	}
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

func (p *AuthorizationPipeline) AuthorizeSecurity(ctx context.Context, security authn.SecurityContext, permission string, resource Resource) (decision Decision, err error) {
	security = security.Clone()
	permission = strings.TrimSpace(permission)
	defer func() {
		decision.AuditEvents = append(decision.AuditEvents, authorizationAudit(security, permission, resource, decision, err, p.now()))
	}()
	if security.Principal.ID == "" || security.Principal.TenantID == "" || permission == "" {
		return Decision{Effect: EffectDeny, Reason: ErrInvalidSecurityContext.Error(), Source: "security"}, nil
	}
	if !security.Credential.ExpiresAt.IsZero() && !p.now().Before(security.Credential.ExpiresAt) {
		return Decision{Effect: EffectDeny, Reason: authn.ErrExpiredCredentials.Error(), Source: "credential"}, nil
	}
	if security.Credential.AudienceBound {
		targetAudience := strings.TrimSpace(p.audience(permission, resource))
		if targetAudience == "" || !audienceAllows(security.Credential.Audience, targetAudience) {
			return Decision{Effect: EffectDeny, Reason: authn.ErrAudienceMismatch.Error(), Source: "credential.audience"}, nil
		}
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
	if err == nil {
		subjectDecision = p.enforceDecisionConstraints(subjectDecision)
	}
	if err != nil || !subjectDecision.IsAllowed() || actor == nil {
		return subjectDecision, err
	}
	if security.Credential.DelegationID == "" {
		return Decision{Effect: EffectDeny, Reason: ErrDelegationRequired.Error(), Source: "delegation"}, nil
	}
	if actor.TenantID != security.Principal.TenantID {
		return Decision{Effect: EffectDeny, Reason: authn.ErrTenantBoundary.Error(), Source: "actor"}, nil
	}
	if p.delegation == nil {
		return Decision{Effect: EffectDeny, Reason: ErrDelegationRequired.Error(), Source: "delegation.validator"}, nil
	}
	actorSubject, actorErr := PrincipalToSubject(actor.Clone())
	if actorErr != nil {
		return Decision{}, actorErr
	}
	access := DelegationAccess{Mode: DelegationModeRestricted}
	if evaluator, ok := p.delegation.(DelegationAccessEvaluator); ok {
		access, err = evaluator.EvaluateDelegationAccess(ctx, security.Credential.DelegationID, actorSubject, subject, permission, resource)
	} else {
		err = p.delegation.ValidateDelegationAccess(ctx, security.Credential.DelegationID, actorSubject, subject, permission, resource)
	}
	if err != nil {
		return Decision{Effect: EffectDeny, Reason: err.Error(), Source: "delegation"}, nil
	}
	actorPermission := permission
	switch access.Mode {
	case "", DelegationModeRestricted:
		// Restricted delegation intersects the actor's business permission.
	case DelegationModeImpersonation:
		actorPermission = strings.TrimSpace(access.ActorPermission)
		if actorPermission == "" {
			actorPermission = "iam:impersonate"
		}
		if err := authn.EvaluateStepUp(security, authn.StepUpRequirement{
			MinimumAssurance: access.MinimumAssurance,
			MaximumAge:       access.MaximumAuthenticationAge,
		}, p.now()); err != nil {
			return Decision{Effect: EffectDeny, Reason: err.Error(), Source: "delegation.step_up"}, nil
		}
	default:
		return Decision{Effect: EffectDeny, Reason: ErrDelegationRequired.Error(), Source: "delegation.mode"}, nil
	}
	actorSubject.Actor = nil
	actorDecision, err := p.base.Authorize(ctx, actorSubject, actorPermission, resource)
	if err != nil {
		return Decision{}, err
	}
	actorDecision = p.enforceDecisionConstraints(actorDecision)
	if !actorDecision.IsAllowed() {
		actorDecision.Source = "actor." + actorDecision.Source
		actorDecision.Reason = "delegated actor denied: " + actorDecision.Reason
		return actorDecision, nil
	}
	return intersectDecisions(subjectDecision, actorDecision, p.constraints), nil
}

func (p *AuthorizationPipeline) enforceDecisionConstraints(decision Decision) Decision {
	if decision.Effect != EffectModify {
		return decision
	}
	if len(decision.Constraints) == 0 {
		return Decision{Effect: EffectDeny, Reason: authorization.ErrInvalidConstraint.Error(), Source: "constraint"}
	}
	constraints, err := authorization.NormalizeConstraintsWithRegistry(decision.Constraints, p.constraints)
	if err != nil {
		return Decision{Effect: EffectDeny, Reason: err.Error(), Source: "constraint"}
	}
	decision.Constraints = constraints
	return decision
}

func audienceAllows(values []string, expected string) bool {
	for _, value := range values {
		if value = strings.TrimSpace(value); value == expected || value == "*" {
			return true
		}
	}
	return false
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

func intersectDecisions(subject, actor Decision, registry *authorization.ConstraintRegistry) Decision {
	effect := EffectAllow
	if subject.Effect == EffectModify || actor.Effect == EffectModify {
		effect = EffectModify
	}
	constraints, err := authorization.MergeConstraintsWithRegistry(registry, subject.Constraints, actor.Constraints)
	if err != nil {
		return Decision{Effect: EffectDeny, Reason: err.Error(), Source: "intersection"}
	}
	return Decision{
		Allowed: true, Effect: effect,
		Reason:      "subject and delegated actor allowed",
		Constraints: constraints, Source: fmt.Sprintf("intersection(%s,%s)", subject.Source, actor.Source),
	}
}

func authorizationAudit(security authn.SecurityContext, permission string, resource Resource, decision Decision, err error, at time.Time) audit.Event {
	outcome := audit.OutcomeDenied
	code := sdkerr.CodeAuthorizationDenied
	if err != nil {
		outcome = audit.OutcomeFailure
		code = sdkerr.CodeOf(err)
	} else if decision.IsAllowed() {
		outcome = audit.OutcomeSuccess
		code = ""
	}
	actor := audit.Identity{}
	if security.Principal.Actor != nil {
		actor = audit.Identity{Type: string(security.Principal.Actor.Type), ID: security.Principal.Actor.ID, TenantID: security.Principal.Actor.TenantID}
	}
	methods := make([]string, 0, len(security.Credential.Evidence))
	for _, evidence := range security.Credential.Evidence {
		methods = append(methods, string(evidence.Method))
	}
	return audit.Event{Category: audit.CategoryAuthorization, Action: "authorize", Outcome: outcome, Code: code, TenantID: security.Principal.TenantID, AppID: security.Credential.AppID, Actor: actor, Subject: audit.Identity{Type: string(security.Principal.Type), ID: security.Principal.ID, TenantID: security.Principal.TenantID}, Resource: audit.Resource{Type: resource.Type, ID: resource.ID, TenantID: resource.TenantID, ProjectID: resource.ProjectID, AppID: resource.AppID}, CredentialID: security.Credential.CredentialID, SessionID: security.Credential.SessionID, DelegationID: security.Credential.DelegationID, Permission: permission, AuthenticationMethods: methods, Assurance: security.EffectiveAssurance(), Reason: decision.Reason, At: at}
}
