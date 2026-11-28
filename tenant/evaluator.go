package tenant

import (
	"context"
	"errors"
	"fmt"
	authn "github.com/watertreestar/authz-sdk/authn"
	resourcecore "github.com/watertreestar/authz-sdk/resource"
	"sort"
	"strings"
	"time"

	core "github.com/watertreestar/authz-sdk"

	authorization "github.com/watertreestar/authz-sdk/authz"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

type Evaluator struct {
	registry *core.Registry
	now      func() time.Time
}

type EvaluatorOption func(*Evaluator)

func WithEvaluationClock(now func() time.Time) EvaluatorOption {
	return func(evaluator *Evaluator) {
		if now != nil {
			evaluator.now = now
		}
	}
}

func NewEvaluator(registry *core.Registry, options ...EvaluatorOption) (*Evaluator, error) {
	if registry == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	evaluator := &Evaluator{registry: registry, now: time.Now}
	for _, option := range options {
		option(evaluator)
	}
	return evaluator, nil
}

func (e *Evaluator) EffectiveRole(state State, tenantID, roleID string) (EffectiveRole, error) {
	tenantIndex := state.tenantIndex(tenantID)
	if tenantIndex < 0 {
		return EffectiveRole{}, fmt.Errorf("%w: tenant %s", ErrNotFound, tenantID)
	}
	rootIndex := state.roleIndex(tenantID, roleID)
	if rootIndex < 0 {
		return EffectiveRole{}, fmt.Errorf("%w: role %s", ErrNotFound, roleID)
	}
	rootAppID := state.Roles[rootIndex].AppID
	roleIDs := make(map[string]bool)
	modules := make(map[string]bool)
	features := make(map[string]bool)
	policies := make([]Policy, 0)
	visiting := make(map[string]bool)
	var collect func(string) error
	collect = func(current string) error {
		if roleIDs[current] {
			return nil
		}
		if visiting[current] {
			return fmt.Errorf("%w: role inheritance cycle at %s", ErrConflict, current)
		}
		index := state.roleIndex(tenantID, current)
		if index < 0 {
			return fmt.Errorf("%w: role %s", ErrNotFound, current)
		}
		role := state.Roles[index]
		if role.AppID != rootAppID {
			return fmt.Errorf("%w: role %s (app %q) cannot inherit across app boundary into %q", ErrInvalid, role.ID, role.AppID, rootAppID)
		}
		visiting[current] = true
		for _, parentID := range role.ParentIDs {
			if err := collect(parentID); err != nil {
				return err
			}
		}
		visiting[current] = false
		roleIDs[current] = true
		for _, module := range role.Modules {
			modules[module] = true
		}
		for _, feature := range role.Features {
			features[feature] = true
		}
		for _, policy := range role.Policies {
			policies = append(policies, clonePolicy(policy))
		}
		return nil
	}
	if err := collect(roleID); err != nil {
		return EffectiveRole{}, err
	}

	entitled := stringSet(state.Tenants[tenantIndex].EntitledModules)
	for module := range modules {
		if !entitled[module] {
			delete(modules, module)
		}
	}
	for _, feature := range e.registry.Metadata().Features {
		if modules[feature.Module] {
			features[feature.Code] = true
		}
	}
	for featureCode := range features {
		feature, exists := e.registry.Feature(featureCode)
		if !exists || (feature.Module != "" && !entitled[feature.Module]) {
			delete(features, featureCode)
		}
	}
	featureCodes := setKeys(features)
	if len(featureCodes) > 0 {
		expanded, err := e.registry.ExpandFeatures(featureCodes...)
		if err != nil {
			return EffectiveRole{}, err
		}
		featureCodes = expanded
	}
	permissions := make([]string, 0)
	if len(featureCodes) > 0 {
		resolved, err := e.registry.FeaturePermissions(featureCodes...)
		if err != nil {
			return EffectiveRole{}, err
		}
		if len(resolved) > 0 {
			resolved, err = e.registry.Expand(resolved...)
			if err != nil {
				return EffectiveRole{}, err
			}
		}
		permissions = resolved
	}
	sortPolicies(policies)
	return EffectiveRole{
		TenantID: tenantID, AppID: rootAppID, RoleID: roleID, Roles: setKeys(roleIDs), Modules: setKeys(modules),
		Features: featureCodes, Permissions: permissions, Policies: policies,
	}, nil
}

type subjectProjection struct {
	subject            EffectiveSubject
	appRoles           []string
	tenantRoles        []string
	featurePermissions []string
}

func (e *Evaluator) projectSubject(state State, tenantID, projectID, appID, subjectType, subjectID string) (subjectProjection, error) {
	if tenantID == "" || subjectType == "" || subjectID == "" {
		return subjectProjection{}, fmt.Errorf("%w: tenant, subject type and subject id are required", ErrInvalid)
	}
	if appID != strings.TrimSpace(appID) {
		return subjectProjection{}, fmt.Errorf("%w: app id must not have surrounding whitespace", ErrInvalid)
	}
	if state.tenantIndex(tenantID) < 0 {
		return subjectProjection{}, fmt.Errorf("%w: tenant %s", ErrNotFound, tenantID)
	}
	if projectID != "" && state.projectIndex(tenantID, projectID) < 0 {
		return subjectProjection{}, fmt.Errorf("%w: project %s", ErrNotFound, projectID)
	}
	result := EffectiveSubject{TenantID: tenantID, ProjectID: projectID, AppID: appID, SubjectType: subjectType, SubjectID: subjectID}
	roles := make(map[string]bool)
	appRoles := make(map[string]bool)
	tenantRoles := make(map[string]bool)
	modules := make(map[string]bool)
	features := make(map[string]bool)
	featurePermissions := make(map[string]bool)
	permissions := make(map[string]bool)
	policies := make([]Policy, 0)
	// One role contributes the same grants regardless of how many applicable
	// assignments reference it. Deduplicate per evaluation, never across snapshots
	// or requests, so expiry and state changes cannot leave stale permissions.
	projectedRoles := make(map[string]bool)
	now := e.now()
	for _, assignment := range state.Assignments {
		if assignment.TenantID != tenantID || assignment.SubjectType != subjectType || assignment.SubjectID != subjectID || assignment.Expired(now) {
			continue
		}
		if projectID == "" {
			if assignment.ProjectID != "" {
				continue
			}
		} else if assignment.ProjectID != "" && assignment.ProjectID != projectID {
			continue
		}
		roleIdx := state.roleIndex(tenantID, assignment.RoleID)
		if roleIdx < 0 {
			return subjectProjection{}, fmt.Errorf("%w: role %s", ErrNotFound, assignment.RoleID)
		}
		roleAppID := state.Roles[roleIdx].AppID
		if !roleMatchesApp(roleAppID, appID) {
			continue
		}
		if projectedRoles[assignment.RoleID] {
			continue
		}
		effective, err := e.EffectiveRole(state, tenantID, assignment.RoleID)
		if err != nil {
			return subjectProjection{}, err
		}
		projectedRoles[assignment.RoleID] = true
		roles[assignment.RoleID] = true
		if effective.AppID != "" {
			appRoles[assignment.RoleID] = true
		} else {
			tenantRoles[assignment.RoleID] = true
		}
		for _, role := range effective.Roles {
			roles[role] = true
			if effective.AppID != "" {
				appRoles[role] = true
			} else {
				tenantRoles[role] = true
			}
		}
		for _, module := range effective.Modules {
			modules[module] = true
		}
		for _, feature := range effective.Features {
			features[feature] = true
		}
		for _, permission := range effective.Permissions {
			featurePermissions[permission] = true
			permissions[permission] = true
		}
		policies = append(policies, effective.Policies...)
	}
	unconditionalDenies := make([]Policy, 0)
	for _, policy := range policies {
		if policy.Effect == EffectDeny && len(policy.Conditions) == 0 {
			unconditionalDenies = append(unconditionalDenies, policy)
		}
	}
	isUnconditionallyDenied := func(perm string) bool {
		for _, deny := range unconditionalDenies {
			if permissionMatches(deny.Permission, perm) {
				return true
			}
		}
		return false
	}
	for _, policy := range policies {
		if policy.Effect != EffectAllow || len(policy.Conditions) > 0 {
			continue
		}
		perm := strings.TrimSpace(policy.Permission)
		if perm == "" || isUnconditionallyDenied(perm) {
			continue
		}
		if perm != "*" && !strings.HasSuffix(perm, "*") {
			if _, exists := e.registry.Permission(perm); exists {
				expanded, err := e.registry.Expand(perm)
				if err != nil {
					return subjectProjection{}, err
				}
				for _, code := range expanded {
					permissions[code] = true
				}
				continue
			}
		}
		permissions[perm] = true
	}
	for _, deny := range unconditionalDenies {
		for perm := range permissions {
			if permissionMatches(deny.Permission, perm) {
				delete(permissions, perm)
			}
		}
	}
	result.Roles = setKeys(roles)
	result.Modules = setKeys(modules)
	result.Features = setKeys(features)
	result.Permissions = setKeys(permissions)
	sortPolicies(policies)
	result.Policies = policies
	return subjectProjection{
		subject:            result,
		appRoles:           setKeys(appRoles),
		tenantRoles:        setKeys(tenantRoles),
		featurePermissions: setKeys(featurePermissions),
	}, nil
}

// EffectiveSubject returns the subject's tenant-wide (AppID == "") effective
// roles, features, permissions and policies. App-scoped roles are never mixed
// into an empty-app query.
func (e *Evaluator) EffectiveSubject(state State, tenantID, projectID, subjectType, subjectID string) (EffectiveSubject, error) {
	return e.EffectiveSubjectForApp(state, tenantID, projectID, "", subjectType, subjectID)
}

// EffectiveSubjectForApp returns the subject's effective roles and permissions
// for the given application scope. When appID is empty, only tenant-wide roles
// (Role.AppID == "") are included. When appID is non-empty, only roles scoped
// to appID and tenant-wide roles (Role.AppID == "") are included; roles scoped
// to any other application are excluded. Permissions includes feature/module
// permissions and unconditional EffectAllow policies expanded via the Registry
// (minus unconditional EffectDeny matches).
func (e *Evaluator) EffectiveSubjectForApp(state State, tenantID, projectID, appID, subjectType, subjectID string) (EffectiveSubject, error) {
	projected, err := e.projectSubject(state, tenantID, projectID, appID, subjectType, subjectID)
	if err != nil {
		return EffectiveSubject{}, err
	}
	return projected.subject, nil
}

// EffectiveAppAccess summarizes whether a subject holds an entry role scoped
// directly to appID (HasAppRole / AppRoles) together with the effective
// permissions applicable inside that application.
func (e *Evaluator) EffectiveAppAccess(state State, tenantID, projectID, appID, subjectType, subjectID string) (EffectiveAppAccess, error) {
	if strings.TrimSpace(appID) == "" || appID != strings.TrimSpace(appID) {
		return EffectiveAppAccess{}, fmt.Errorf("%w: app id is required", ErrInvalid)
	}
	projected, err := e.projectSubject(state, tenantID, projectID, appID, subjectType, subjectID)
	if err != nil {
		return EffectiveAppAccess{}, err
	}
	return EffectiveAppAccess{
		TenantID:    projected.subject.TenantID,
		ProjectID:   projected.subject.ProjectID,
		AppID:       appID,
		SubjectType: projected.subject.SubjectType,
		SubjectID:   projected.subject.SubjectID,
		HasAppRole:  len(projected.appRoles) > 0,
		AppRoles:    projected.appRoles,
		TenantRoles: projected.tenantRoles,
		Roles:       projected.subject.Roles,
		Modules:     projected.subject.Modules,
		Features:    projected.subject.Features,
		Permissions: projected.subject.Permissions,
		Policies:    projected.subject.Policies,
	}, nil
}

func roleMatchesApp(roleAppID, targetAppID string) bool {
	if targetAppID == "" {
		return roleAppID == ""
	}
	return roleAppID == "" || roleAppID == targetAppID
}

func (e *Evaluator) Authorize(state State, subject authn.Principal, permission string, resource resourcecore.Resource) (authorization.Decision, error) {
	permission = strings.TrimSpace(permission)
	if subject.ID == "" || subject.TenantID == "" || permission == "" {
		return authorization.Decision{Effect: authorization.EffectDeny, Reason: "subject, tenant and permission are required", Source: "tenant"}, nil
	}
	tenantID := resource.TenantID
	if tenantID == "" {
		tenantID = subject.TenantID
	}
	if tenantID != subject.TenantID {
		return authorization.Decision{Effect: authorization.EffectDeny, Reason: "tenant boundary violation", Source: "tenant"}, nil
	}
	tenantIndex := state.tenantIndex(tenantID)
	if tenantIndex < 0 {
		return authorization.Decision{Effect: authorization.EffectDeny, Reason: "tenant not found", Source: "tenant"}, nil
	}
	if state.Tenants[tenantIndex].Status != StatusActive {
		return authorization.Decision{Effect: authorization.EffectDeny, Reason: "tenant is not active", Source: "tenant"}, nil
	}
	if resource.ProjectID != "" {
		projectIndex := state.projectIndex(tenantID, resource.ProjectID)
		if projectIndex < 0 {
			return authorization.Decision{Effect: authorization.EffectDeny, Reason: "project not found", Source: "tenant"}, nil
		}
		if state.Projects[projectIndex].Status != StatusActive {
			return authorization.Decision{Effect: authorization.EffectDeny, Reason: "project is not active", Source: "tenant"}, nil
		}
	}
	decision, err := e.evaluateIdentity(state, subject, permission, resource)
	if err != nil || !decision.Allowed() || subject.Actor == nil {
		return decision, err
	}
	if subject.Actor.TenantID != tenantID {
		return authorization.Decision{Effect: authorization.EffectDeny, Reason: "actor tenant boundary violation", Source: "tenant.actor"}, nil
	}
	actorDecision, err := e.evaluateIdentity(state, *subject.Actor, permission, resource)
	if err != nil {
		return authorization.Decision{}, err
	}
	if !actorDecision.Allowed() {
		actorDecision.Source = "tenant.actor"
		actorDecision.Reason = "delegated actor denied: " + actorDecision.Reason
		return actorDecision, nil
	}
	constraints, mergeErr := authorization.MergeConstraints(decision.Constraints, actorDecision.Constraints)
	if mergeErr != nil {
		return authorization.Decision{Effect: authorization.EffectDeny, Reason: mergeErr.Error(), Source: "tenant.intersection"}, nil
	}
	decision.Constraints = constraints
	if decision.Effect == authorization.EffectModify || actorDecision.Effect == authorization.EffectModify {
		decision.Effect = authorization.EffectModify
	}
	decision.Reason = "subject and delegated actor allowed"
	decision.Source = "tenant.intersection"
	return decision, nil
}

func (e *Evaluator) evaluateIdentity(state State, subject authn.Principal, permission string, resource resourcecore.Resource) (authorization.Decision, error) {
	projected, err := e.projectSubject(state, subject.TenantID, resource.ProjectID, resource.AppID, string(subject.Type), subject.ID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return authorization.Decision{Effect: authorization.EffectDeny, Reason: err.Error(), Source: "tenant"}, nil
		}
		return authorization.Decision{}, err
	}
	effective := projected.subject
	attributes := decisionAttributes(subject, resource)
	for _, policy := range effective.Policies {
		if policy.Effect == EffectDeny && permissionMatches(policy.Permission, permission) && conditionsMatch(policy.Conditions, attributes) {
			reason := policy.Reason
			if reason == "" {
				reason = "explicit deny policy matched"
			}
			return authorization.Decision{Effect: authorization.EffectDeny, Reason: reason, Source: "tenant.policy"}, nil
		}
	}
	modifyConstraints := []authorization.Constraint{}
	modifyReason := ""
	for _, policy := range effective.Policies {
		if policy.Effect == EffectModify && permissionMatches(policy.Permission, permission) && conditionsMatch(policy.Conditions, attributes) {
			modifyConstraints = append(modifyConstraints, policy.Constraints...)
			if policy.Reason != "" {
				modifyReason = policy.Reason
			}
		}
	}
	if len(modifyConstraints) > 0 {
		merged, mergeErr := authorization.MergeConstraints(modifyConstraints)
		if mergeErr != nil {
			return authorization.Decision{Effect: authorization.EffectDeny, Reason: mergeErr.Error(), Source: "tenant.policy"}, nil
		}
		if modifyReason == "" {
			modifyReason = "modify policy matched"
		}
		return authorization.Decision{Effect: authorization.EffectModify, Reason: modifyReason, Constraints: merged, Source: "tenant.policy"}, nil
	}
	for _, granted := range projected.featurePermissions {
		if permissionMatches(granted, permission) {
			return authorization.Decision{Effect: authorization.EffectAllow, Reason: "feature permission granted", Source: "tenant.feature"}, nil
		}
	}
	for _, policy := range effective.Policies {
		if policy.Effect == EffectAllow && permissionMatches(policy.Permission, permission) && conditionsMatch(policy.Conditions, attributes) {
			reason := policy.Reason
			if reason == "" {
				reason = "allow policy matched"
			}
			return authorization.Decision{Effect: authorization.EffectAllow, Reason: reason, Source: "tenant.policy"}, nil
		}
	}
	for _, granted := range effective.Permissions {
		if permissionMatches(granted, permission) {
			return authorization.Decision{Effect: authorization.EffectAllow, Reason: "allow policy dependency granted", Source: "tenant.policy"}, nil
		}
	}
	return authorization.Decision{Effect: authorization.EffectDeny, Reason: "no effective permission", Source: "tenant"}, nil
}

// StateProvider supplies an already-loaded snapshot. The SDK does not prescribe where it comes from.
type StateProvider interface {
	AuthorizationState(ctx context.Context, tenantID string) (State, error)
}

type StateProviderFunc func(context.Context, string) (State, error)

func (function StateProviderFunc) AuthorizationState(ctx context.Context, tenantID string) (State, error) {
	return function(ctx, tenantID)
}

// Authorizer adapts the pure Evaluator to the SDK's existing Authorizer contract.
type Authorizer struct {
	evaluator *Evaluator
	provider  StateProvider
}

func NewAuthorizer(evaluator *Evaluator, provider StateProvider) (*Authorizer, error) {
	if evaluator == nil || provider == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	return &Authorizer{evaluator: evaluator, provider: provider}, nil
}

func (a *Authorizer) Authorize(ctx context.Context, subject authn.Principal, permission string, resource resourcecore.Resource) (authorization.Decision, error) {
	state, err := a.provider.AuthorizationState(ctx, subject.TenantID)
	if err != nil {
		return authorization.Decision{}, err
	}
	return a.evaluator.Authorize(state, subject, permission, resource)
}

func decisionAttributes(subject authn.Principal, resource resourcecore.Resource) map[string]string {
	attributes := map[string]string{
		"tenant_id":           subject.TenantID,
		"subject.id":          subject.ID,
		"subject.type":        string(subject.Type),
		"resource.type":       resource.Kind,
		"resource.id":         resource.ID,
		"resource.tenant_id":  resource.TenantID,
		"resource.project_id": resource.ProjectID,
		"resource.app_id":     resource.AppID,
		"resource.namespace":  resource.Namespace,
		"resource.name":       resource.Name,
	}
	for key, value := range subject.Attributes {
		if _, reserved := attributes["subject."+key]; !reserved {
			value, ok := value.(string)
			if !ok {
				continue
			}
			attributes["subject."+key] = value
		}
	}
	for key, value := range resource.Attributes {
		if _, reserved := attributes["resource."+key]; !reserved {
			value, ok := value.(string)
			if !ok {
				continue
			}
			attributes["resource."+key] = value
		}
	}
	return attributes
}

func permissionMatches(pattern, permission string) bool {
	if pattern == "*" || pattern == permission {
		return true
	}
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(permission, strings.TrimSuffix(pattern, "*"))
	}
	return false
}

func conditionsMatch(conditions []Condition, attributes map[string]string) bool {
	for _, condition := range conditions {
		value, exists := attributes[condition.Attribute]
		in := contains(condition.Values, value)
		switch condition.Operator {
		case ConditionEqual, ConditionIn:
			if !exists || !in {
				return false
			}
		case ConditionNotEqual, ConditionNotIn:
			if exists && in {
				return false
			}
		case ConditionPrefix:
			if !exists || !hasAnyPrefix(value, condition.Values) {
				return false
			}
		case ConditionNotPrefix:
			if exists && hasAnyPrefix(value, condition.Values) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func hasAnyPrefix(value string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}

func sortPolicies(policies []Policy) {
	sort.SliceStable(policies, func(i, j int) bool {
		if policies[i].Effect == policies[j].Effect {
			return policies[i].Permission < policies[j].Permission
		}
		return policies[i].Effect == EffectDeny
	})
}
