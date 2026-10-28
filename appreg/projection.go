package appreg

import (
	"context"
	"fmt"
	"time"

	core "authz-sdk"
	"authz-sdk/grant"
	"authz-sdk/sdkerr"
	"authz-sdk/tenant"
)

// Client projects an active installation into the current SDK's M2M client model.
func Client(state State, tenantID, appID string) (core.Client, error) {
	installationIndex := state.installationIndex(tenantID, appID)
	appIndex := state.appIndex(appID)
	if installationIndex < 0 || appIndex < 0 {
		return core.Client{}, ErrNotInstalled
	}
	installation := state.Installations[installationIndex]
	app := state.Apps[appIndex]
	return core.Client{
		ID: installation.ServiceSubjectID, Name: app.Name, TenantID: tenantID,
		Enabled:          installation.Status == tenant.StatusActive && app.Published,
		GrantedScopes:    append([]string(nil), installation.ApprovedScopes...),
		AllowedAudiences: append([]string(nil), installation.Audiences...),
		Attributes:       map[string]string{"app_id": appID},
	}, nil
}

// ActiveAppGrant projects only a currently active cross-tenant grant.
func ActiveAppGrant(state State, id string, now time.Time) (grant.AppGrant, error) {
	i := state.appGrantIndex(id)
	if i < 0 {
		return grant.AppGrant{}, ErrNotFound
	}
	value := state.AppGrants[i]
	if value.Status != AppGrantActive || !now.Before(value.ExpiresAt) {
		return grant.AppGrant{}, ErrAppGrantDenied
	}
	return grant.AppGrant{ID: value.ID, ProviderTenantID: value.ProviderTenantID, ProviderAppID: value.ProviderAppID, ConsumerTenantID: value.ConsumerTenantID, ConsumerAppID: value.ConsumerAppID, Permissions: append([]string(nil), value.Permissions...), Audiences: append([]string(nil), value.Audiences...), ExpiresAt: value.ExpiresAt, Status: string(value.Status), Enabled: true}, nil
}

// AccessBindings projects an installation into tenant authorization models.
// The host may submit them to tenant.Machine and persist the resulting state itself.
func AccessBindings(registry *core.Registry, state State, tenantID, appID string) (tenant.Role, []tenant.RoleAssignment, error) {
	if registry == nil {
		return tenant.Role{}, nil, sdkerr.ErrInvalidConfiguration
	}
	installationIndex := state.installationIndex(tenantID, appID)
	if installationIndex < 0 {
		return tenant.Role{}, nil, ErrNotInstalled
	}
	installation := state.Installations[installationIndex]
	scopes, err := registry.Expand(installation.ApprovedScopes...)
	if err != nil {
		return tenant.Role{}, nil, err
	}
	policies := make([]tenant.Policy, 0, len(scopes))
	for _, scope := range scopes {
		policies = append(policies, tenant.Policy{Permission: scope, Effect: tenant.EffectAllow, Reason: "application installation scope"})
	}
	roleID := "app:" + appID
	role := tenant.Role{ID: roleID, TenantID: tenantID, Name: "Application " + appID, Policies: policies}
	assignments := make([]tenant.RoleAssignment, 0, len(installation.Projects))
	for _, projectID := range installation.Projects {
		assignments = append(assignments, tenant.RoleAssignment{
			TenantID: tenantID, ProjectID: projectID, SubjectType: string(core.SubjectService),
			SubjectID: installation.ServiceSubjectID, RoleID: roleID, GrantedBy: installation.InstalledBy,
			GrantedAt: installation.InstalledAt,
		})
	}
	return role, assignments, nil
}

// EvaluateDelegation resolves a matching active delegation without reading external state.
func EvaluateDelegation(state State, actor, subject core.Subject, targetAudience string, requestedScopes []string, now time.Time) (core.DelegationApproval, error) {
	if actor.Type != core.SubjectService || actor.TenantID == "" || actor.TenantID != subject.TenantID {
		return core.DelegationApproval{}, core.ErrDelegationNotFound
	}
	appID := actor.Attributes["app_id"]
	if appID == "" {
		return core.DelegationApproval{}, core.ErrDelegationNotFound
	}
	installationIndex := state.installationIndex(actor.TenantID, appID)
	if installationIndex < 0 || state.Installations[installationIndex].Status != tenant.StatusActive || state.Installations[installationIndex].ServiceSubjectID != actor.ID {
		return core.DelegationApproval{}, core.ErrDelegationNotFound
	}
	for _, delegation := range state.Delegations {
		if delegation.TenantID != actor.TenantID || delegation.AppID != appID || delegation.SubjectID != subject.ID || delegation.Audience != targetAudience {
			continue
		}
		if !now.Before(delegation.ExpiresAt) {
			return core.DelegationApproval{}, core.ErrDelegationExpired
		}
		if !subset(requestedScopes, delegation.Scopes) {
			return core.DelegationApproval{}, core.ErrDelegationScopeExceeded
		}
		return core.DelegationApproval{ID: delegation.ID, Scopes: append([]string(nil), delegation.Scopes...), ExpiresAt: delegation.ExpiresAt}, nil
	}
	return core.DelegationApproval{}, core.ErrDelegationNotFound
}

type StateProvider interface {
	ApplicationState(ctx context.Context, tenantID string) (State, error)
}

type StateProviderFunc func(context.Context, string) (State, error)

func (function StateProviderFunc) ApplicationState(ctx context.Context, tenantID string) (State, error) {
	return function(ctx, tenantID)
}

// DelegationValidator adapts pure app state to the current TokenExchangeService contract.
type DelegationValidator struct {
	provider StateProvider
	now      func() time.Time
}

func NewDelegationValidator(provider StateProvider, now func() time.Time) (*DelegationValidator, error) {
	if provider == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	if now == nil {
		now = time.Now
	}
	return &DelegationValidator{provider: provider, now: now}, nil
}

func (v *DelegationValidator) ValidateDelegation(ctx context.Context, actor, subject core.Subject, targetAudience string, requestedScopes []string) (core.DelegationApproval, error) {
	state, err := v.provider.ApplicationState(ctx, actor.TenantID)
	if err != nil {
		return core.DelegationApproval{}, fmt.Errorf("load application state: %w", err)
	}
	return EvaluateDelegation(state, actor, subject, targetAudience, requestedScopes, v.now())
}
