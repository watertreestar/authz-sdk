package authz

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"authz-sdk/audit"
	"authz-sdk/authn"
	authorization "authz-sdk/authz"
	"authz-sdk/relationship"
	resourcecore "authz-sdk/resource"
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
	base         Authorizer
	registry     *Registry
	delegation   DelegationAccessValidator
	audience     func(string, Resource) string
	constraints  *authorization.ConstraintRegistry
	relationship relationship.Checker
	mapRelation  RelationshipRequestMapper
	selectors    ResourceSelectorResolver
	now          func() time.Time
}

// RelationshipRequestMapper maps a normalized SDK authorization request to a
// relationship check. The pipeline validates that tenant, subject, and target
// still refer to the original request before invoking the checker.
type RelationshipRequestMapper func(Subject, string, Resource) (relationship.CheckRequest, error)

// ResourceSelectorResolver returns every resource boundary that must match.
// Multiple selectors are combined with AND semantics.
type ResourceSelectorResolver func(Subject, string, Resource) ([]resourcecore.Selector, error)

func WithAuthorizationConstraintRegistry(registry *authorization.ConstraintRegistry) AuthorizationPipelineOption {
	return func(pipeline *AuthorizationPipeline) { pipeline.constraints = registry }
}

func WithRelationshipChecker(checker relationship.Checker, mapper RelationshipRequestMapper) AuthorizationPipelineOption {
	return func(pipeline *AuthorizationPipeline) {
		pipeline.relationship = checker
		pipeline.mapRelation = mapper
	}
}

func WithResourceSelectorResolver(resolver ResourceSelectorResolver) AuthorizationPipelineOption {
	return func(pipeline *AuthorizationPipeline) { pipeline.selectors = resolver }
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
	if (pipeline.relationship == nil) != (pipeline.mapRelation == nil) {
		return nil, sdkerr.ErrInvalidConfiguration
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
	subjectDecision, err := p.authorizePrincipal(ctx, subject, permission, resource)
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
	actorDecision, err := p.authorizePrincipal(ctx, actorSubject, actorPermission, resource)
	if err != nil {
		return actorDecision, err
	}
	if !actorDecision.IsAllowed() {
		actorDecision.Source = "actor." + actorDecision.Source
		actorDecision.Reason = "delegated actor denied: " + actorDecision.Reason
		return actorDecision, nil
	}
	return intersectDecisions(subjectDecision, actorDecision, p.constraints), nil
}

func (p *AuthorizationPipeline) authorizePrincipal(ctx context.Context, subject Subject, permission string, target Resource) (Decision, error) {
	decision, err := p.base.Authorize(ctx, subject, permission, target)
	if err != nil {
		return decision, err
	}
	decision = p.enforceDecisionConstraints(decision)
	if !decision.IsAllowed() {
		return decision, nil
	}
	if p.selectors != nil {
		selectors, resolveErr := p.selectors(subject, permission, target)
		if resolveErr != nil {
			return Decision{Effect: EffectDeny, Reason: resolveErr.Error(), Source: "resource.selector"}, fmt.Errorf("resolve resource selector: %w", resolveErr)
		}
		resource := resourcecore.Resource{Scheme: target.Scheme, TenantID: target.TenantID, AppID: target.AppID, Kind: target.Type, Namespace: target.Namespace, ProjectID: target.ProjectID, Name: target.Name, ID: target.ID, Attributes: stringAttributes(target.Attributes)}
		for _, selector := range selectors {
			matched, matchErr := selector.Match(resource)
			if matchErr != nil {
				return Decision{Effect: EffectDeny, Reason: matchErr.Error(), Source: "resource.selector"}, fmt.Errorf("match resource selector: %w", matchErr)
			}
			if !matched {
				return Decision{Effect: EffectDeny, Reason: ErrAuthorizationDenied.Error(), Source: "resource.selector"}, nil
			}
		}
		if len(selectors) > 0 {
			decision.Source = combineSource(decision.Source, "resource.selector")
		}
	}
	if p.relationship != nil {
		request, mapErr := p.mapRelation(subject, permission, target)
		if mapErr != nil {
			return Decision{Effect: EffectDeny, Reason: mapErr.Error(), Source: "relationship.mapper"}, fmt.Errorf("map relationship request: %w", mapErr)
		}
		if !validRelationshipMapping(request, subject, target) {
			return Decision{Effect: EffectDeny, Reason: relationship.ErrInvalid.Error(), Source: "relationship.mapper"}, relationship.ErrInvalid
		}
		relationshipDecision, checkErr := p.relationship.Check(ctx, request)
		if checkErr != nil {
			return Decision{Effect: EffectDeny, Reason: checkErr.Error(), Source: "relationship"}, fmt.Errorf("relationship check: %w", checkErr)
		}
		if !relationshipDecision.Allowed {
			return Decision{Effect: EffectDeny, Reason: ErrAuthorizationDenied.Error(), Source: "relationship"}, nil
		}
		decision.RelationshipProof = append([]relationship.Tuple(nil), relationshipDecision.Proof...)
		decision.Source = combineSource(decision.Source, "relationship")
	}
	return decision, nil
}

func validRelationshipMapping(request relationship.CheckRequest, subject Subject, target Resource) bool {
	return strings.TrimSpace(request.TenantID) == subject.TenantID &&
		strings.TrimSpace(request.Subject.Type) == string(subject.Type) && strings.TrimSpace(request.Subject.ID) == subject.ID &&
		strings.TrimSpace(request.Resource.Type) == target.Type && strings.TrimSpace(request.Resource.ID) == target.ID &&
		strings.TrimSpace(request.Relation) != ""
}

func stringAttributes(values map[string]string) map[string]any {
	if len(values) == 0 {
		return nil
	}
	result := make(map[string]any, len(values))
	for key, value := range values {
		result[key] = value
	}
	return result
}

func combineSource(left, right string) string {
	if strings.TrimSpace(left) == "" {
		return right
	}
	return left + "+" + right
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
	proof := append(append([]relationship.Tuple(nil), subject.RelationshipProof...), actor.RelationshipProof...)
	return Decision{
		Allowed: true, Effect: effect,
		Reason:      "subject and delegated actor allowed",
		Constraints: constraints, Source: fmt.Sprintf("intersection(%s,%s)", subject.Source, actor.Source), RelationshipProof: proof,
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
	details := map[string]string{"decision_source": decision.Source}
	if len(decision.RelationshipProof) > 0 {
		details["relationship_proof_count"] = strconv.Itoa(len(decision.RelationshipProof))
	}
	if security.Credential.AppGrantID != "" {
		details["app_grant_id"] = security.Credential.AppGrantID
	}
	return audit.Event{Category: audit.CategoryAuthorization, Action: "authorize", Outcome: outcome, Code: code, TenantID: security.Principal.TenantID, AppID: security.Credential.AppID, Actor: actor, Subject: audit.Identity{Type: string(security.Principal.Type), ID: security.Principal.ID, TenantID: security.Principal.TenantID}, Resource: audit.Resource{Type: resource.Type, ID: resource.ID, TenantID: resource.TenantID, ProjectID: resource.ProjectID, AppID: resource.AppID}, CredentialID: security.Credential.CredentialID, SessionID: security.Credential.SessionID, DelegationID: security.Credential.DelegationID, Permission: permission, AuthenticationMethods: methods, Assurance: security.EffectiveAssurance(), Reason: decision.Reason, At: at, Details: details}
}
