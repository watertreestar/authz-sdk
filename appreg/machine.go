package appreg

import (
	"fmt"
	"sort"
	"strings"
	"time"

	core "authz-sdk"
	"authz-sdk/sdkerr"
	"authz-sdk/tenant"
)

var (
	ErrInvalid         = sdkerr.New(sdkerr.CodeStateInvalid, sdkerr.ClassInvalidArgument, "appreg: invalid state transition")
	ErrNotFound        = sdkerr.New(sdkerr.CodeStateNotFound, sdkerr.ClassNotFound, "appreg: aggregate not found")
	ErrConflict        = sdkerr.New(sdkerr.CodeStateConflict, sdkerr.ClassConflict, "appreg: aggregate conflict")
	ErrNotInstalled    = sdkerr.New(sdkerr.CodeStateNotFound, sdkerr.ClassNotFound, "appreg: application is not installed")
	ErrScopeDenied     = sdkerr.New(sdkerr.CodeAuthorizationDenied, sdkerr.ClassPermissionDenied, "appreg: scope is not approved")
	ErrAppGrantInvalid = sdkerr.New(sdkerr.CodeAppGrantInvalid, sdkerr.ClassInvalidArgument, "appreg: invalid app grant")
	ErrAppGrantDenied  = sdkerr.New(sdkerr.CodeAppGrantDenied, sdkerr.ClassPermissionDenied, "appreg: app grant exceeds approved boundaries")
)

type Machine struct {
	registry *core.Registry
	now      func() time.Time
}

type MachineOption func(*Machine)

func WithClock(now func() time.Time) MachineOption {
	return func(machine *Machine) {
		if now != nil {
			machine.now = now
		}
	}
}

func NewMachine(registry *core.Registry, options ...MachineOption) (*Machine, error) {
	if registry == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	machine := &Machine{registry: registry, now: time.Now}
	for _, option := range options {
		option(machine)
	}
	return machine, nil
}

func (m *Machine) Register(state State, app App, actorID string) (State, []Event, error) {
	app.ID = strings.TrimSpace(app.ID)
	app.ProviderTenantID = strings.TrimSpace(app.ProviderTenantID)
	app.Name = strings.TrimSpace(app.Name)
	app.RequestedScopes = unique(app.RequestedScopes)
	app.AllowedAudiences = unique(app.AllowedAudiences)
	if app.ID == "" || app.ProviderTenantID == "" || app.Name == "" || len(app.AllowedAudiences) == 0 {
		return state, nil, fmt.Errorf("%w: app id, provider tenant, name and audiences are required", ErrInvalid)
	}
	if state.appIndex(app.ID) >= 0 {
		return state, nil, fmt.Errorf("%w: app %s", ErrConflict, app.ID)
	}
	for _, scope := range app.RequestedScopes {
		if _, exists := m.registry.Permission(scope); !exists {
			return state, nil, fmt.Errorf("%w: %s", core.ErrUnknownPermission, scope)
		}
	}
	if app.CreatedAt.IsZero() {
		app.CreatedAt = m.now()
	}
	next := state.Clone()
	next.Version++
	next.Apps = append(next.Apps, app)
	sort.Slice(next.Apps, func(i, j int) bool { return next.Apps[i].ID < next.Apps[j].ID })
	return next, []Event{m.event("app.registered", "", app.ID, actorID, nil)}, nil
}

func (m *Machine) SetPublished(state State, appID string, published bool, actorID string) (State, []Event, error) {
	index := state.appIndex(appID)
	if index < 0 {
		return state, nil, fmt.Errorf("%w: app %s", ErrNotFound, appID)
	}
	next := state.Clone()
	next.Version++
	next.Apps[index].Published = published
	return next, []Event{m.event("app.publication_changed", "", appID, actorID, map[string][]string{"published": {fmt.Sprint(published)}})}, nil
}

func (m *Machine) Install(state State, tenantState tenant.State, installation Installation) (State, []Event, error) {
	installation.TenantID = strings.TrimSpace(installation.TenantID)
	installation.AppID = strings.TrimSpace(installation.AppID)
	installation.ServiceSubjectID = strings.TrimSpace(installation.ServiceSubjectID)
	installation.ApprovedScopes = unique(installation.ApprovedScopes)
	installation.Audiences = unique(installation.Audiences)
	installation.Projects = unique(installation.Projects)
	if installation.TenantID == "" || installation.AppID == "" || installation.ServiceSubjectID == "" {
		return state, nil, fmt.Errorf("%w: tenant, app and service subject are required", ErrInvalid)
	}
	appIndex := state.appIndex(installation.AppID)
	if appIndex < 0 {
		return state, nil, fmt.Errorf("%w: app %s", ErrNotFound, installation.AppID)
	}
	app := state.Apps[appIndex]
	if !app.Published {
		return state, nil, fmt.Errorf("%w: app %s is not published", ErrInvalid, installation.AppID)
	}
	if state.installationIndex(installation.TenantID, installation.AppID) >= 0 {
		return state, nil, fmt.Errorf("%w: app %s is already installed", ErrConflict, installation.AppID)
	}
	if findTenant(tenantState, installation.TenantID) < 0 {
		return state, nil, fmt.Errorf("%w: tenant %s", ErrNotFound, installation.TenantID)
	}
	if !subset(installation.ApprovedScopes, app.RequestedScopes) {
		return state, nil, ErrScopeDenied
	}
	if !subset(installation.Audiences, app.AllowedAudiences) {
		return state, nil, fmt.Errorf("%w: audience is not allowed by app", ErrInvalid)
	}
	for _, projectID := range installation.Projects {
		if findProject(tenantState, installation.TenantID, projectID) < 0 {
			return state, nil, fmt.Errorf("%w: project %s", ErrNotFound, projectID)
		}
	}
	if installation.Status == "" {
		installation.Status = tenant.StatusActive
	}
	if installation.Status != tenant.StatusActive && installation.Status != tenant.StatusSuspended {
		return state, nil, fmt.Errorf("%w: invalid installation status", ErrInvalid)
	}
	if installation.InstalledAt.IsZero() {
		installation.InstalledAt = m.now()
	}
	next := state.Clone()
	next.Version++
	next.Installations = append(next.Installations, installation)
	sortInstallations(next.Installations)
	return next, []Event{m.event("app.installed", installation.TenantID, installation.AppID, installation.InstalledBy, map[string][]string{"scopes": installation.ApprovedScopes, "projects": installation.Projects})}, nil
}

func (m *Machine) SetInstallationStatus(state State, tenantID, appID string, status tenant.Status, actorID string) (State, []Event, error) {
	index := state.installationIndex(tenantID, appID)
	if index < 0 {
		return state, nil, ErrNotInstalled
	}
	if status != tenant.StatusActive && status != tenant.StatusSuspended {
		return state, nil, fmt.Errorf("%w: invalid installation status", ErrInvalid)
	}
	next := state.Clone()
	next.Version++
	next.Installations[index].Status = status
	return next, []Event{m.event("app.installation_status_changed", tenantID, appID, actorID, map[string][]string{"status": {string(status)}})}, nil
}

func (m *Machine) Uninstall(state State, tenantID, appID, actorID string) (State, []Event, error) {
	index := state.installationIndex(tenantID, appID)
	if index < 0 {
		return state, nil, ErrNotInstalled
	}
	next := state.Clone()
	next.Installations = append(next.Installations[:index], next.Installations[index+1:]...)
	next.Delegations = filterDelegations(next.Delegations, func(value Delegation) bool { return value.TenantID != tenantID || value.AppID != appID })
	next.Version++
	return next, []Event{m.event("app.uninstalled", tenantID, appID, actorID, nil)}, nil
}

func (m *Machine) GrantDelegation(state State, delegation Delegation) (State, []Event, error) {
	delegation.ID = strings.TrimSpace(delegation.ID)
	delegation.TenantID = strings.TrimSpace(delegation.TenantID)
	delegation.AppID = strings.TrimSpace(delegation.AppID)
	delegation.SubjectID = strings.TrimSpace(delegation.SubjectID)
	delegation.Audience = strings.TrimSpace(delegation.Audience)
	delegation.Scopes = unique(delegation.Scopes)
	if delegation.ID == "" || delegation.TenantID == "" || delegation.AppID == "" || delegation.SubjectID == "" || delegation.Audience == "" || delegation.ExpiresAt.IsZero() {
		return state, nil, fmt.Errorf("%w: complete delegation identity, audience and expiry are required", ErrInvalid)
	}
	installationIndex := state.installationIndex(delegation.TenantID, delegation.AppID)
	if installationIndex < 0 || state.Installations[installationIndex].Status != tenant.StatusActive {
		return state, nil, ErrNotInstalled
	}
	installation := state.Installations[installationIndex]
	if !contains(installation.Audiences, delegation.Audience) || !subset(delegation.Scopes, installation.ApprovedScopes) {
		return state, nil, ErrScopeDenied
	}
	if !m.now().Before(delegation.ExpiresAt) {
		return state, nil, fmt.Errorf("%w: delegation is already expired", ErrInvalid)
	}
	if state.delegationIndex(delegation.ID) >= 0 {
		return state, nil, fmt.Errorf("%w: delegation %s", ErrConflict, delegation.ID)
	}
	next := state.Clone()
	next.Version++
	next.Delegations = append(next.Delegations, delegation)
	sort.Slice(next.Delegations, func(i, j int) bool { return next.Delegations[i].ID < next.Delegations[j].ID })
	return next, []Event{m.event("app.delegation_granted", delegation.TenantID, delegation.ID, delegation.ApprovedBy, map[string][]string{"app": {delegation.AppID}, "scopes": delegation.Scopes})}, nil
}

func (m *Machine) RevokeDelegation(state State, delegationID, actorID string) (State, []Event, error) {
	index := state.delegationIndex(delegationID)
	if index < 0 {
		return state, nil, nil
	}
	delegation := state.Delegations[index]
	next := state.Clone()
	next.Delegations = append(next.Delegations[:index], next.Delegations[index+1:]...)
	next.Version++
	return next, []Event{m.event("app.delegation_revoked", delegation.TenantID, delegationID, actorID, nil)}, nil
}

func (m *Machine) RequestAppGrant(state State, value AppGrant) (State, []Event, error) {
	now := m.now()
	value.ID = strings.TrimSpace(value.ID)
	value.ProviderTenantID = strings.TrimSpace(value.ProviderTenantID)
	value.ProviderAppID = strings.TrimSpace(value.ProviderAppID)
	value.ConsumerTenantID = strings.TrimSpace(value.ConsumerTenantID)
	value.ConsumerAppID = strings.TrimSpace(value.ConsumerAppID)
	value.RequestedPermissions = unique(value.RequestedPermissions)
	value.RequestedAudiences = unique(value.RequestedAudiences)
	appIndex := state.appIndex(value.ProviderAppID)
	if value.ID == "" || value.ProviderTenantID == "" || value.ConsumerTenantID == "" || value.ConsumerAppID == "" || appIndex < 0 || state.appGrantIndex(value.ID) >= 0 || !now.Before(value.RequestedExpiresAt) {
		return state, nil, ErrAppGrantInvalid
	}
	app := state.Apps[appIndex]
	if !app.Published || app.ProviderTenantID != value.ProviderTenantID || value.ProviderTenantID == value.ConsumerTenantID || len(value.RequestedPermissions) == 0 || len(value.RequestedAudiences) == 0 || !subset(value.RequestedPermissions, app.RequestedScopes) || !subset(value.RequestedAudiences, app.AllowedAudiences) {
		return state, nil, ErrAppGrantDenied
	}
	value.Status, value.Version, value.CreatedAt, value.UpdatedAt = AppGrantRequested, 1, now, now
	value.Permissions, value.Audiences, value.ExpiresAt, value.DecidedBy = nil, nil, time.Time{}, ""
	next := state.Clone()
	next.Version++
	next.AppGrants = append(next.AppGrants, value)
	sort.Slice(next.AppGrants, func(i, j int) bool { return next.AppGrants[i].ID < next.AppGrants[j].ID })
	return next, []Event{m.event("app.grant_requested", value.ConsumerTenantID, value.ID, value.RequestedBy, map[string][]string{"provider_tenant": {value.ProviderTenantID}, "permissions": value.RequestedPermissions, "audiences": value.RequestedAudiences})}, nil
}

func (m *Machine) ApproveAppGrant(state State, grantID string, permissions, audiences []string, expiresAt time.Time, actorID string) (State, []Event, error) {
	i := state.appGrantIndex(grantID)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	value := state.AppGrants[i]
	permissions, audiences = unique(permissions), unique(audiences)
	if value.Status != AppGrantRequested || len(permissions) == 0 || len(audiences) == 0 || !m.now().Before(expiresAt) || expiresAt.After(value.RequestedExpiresAt) || !subset(permissions, value.RequestedPermissions) || !subset(audiences, value.RequestedAudiences) {
		return state, nil, ErrAppGrantDenied
	}
	next := state.Clone()
	next.Version++
	next.AppGrants[i].Status = AppGrantApproved
	next.AppGrants[i].Permissions = permissions
	next.AppGrants[i].Audiences = audiences
	next.AppGrants[i].ExpiresAt = expiresAt
	next.AppGrants[i].DecidedBy = actorID
	next.AppGrants[i].UpdatedAt = m.now()
	next.AppGrants[i].Version++
	return next, []Event{m.event("app.grant_approved", value.ProviderTenantID, value.ID, actorID, map[string][]string{"permissions": permissions, "audiences": audiences})}, nil
}

func (m *Machine) ActivateAppGrant(state State, grantID, actorID string) (State, []Event, error) {
	return m.transitionAppGrant(state, grantID, AppGrantApproved, AppGrantActive, "app.grant_activated", actorID, false)
}
func (m *Machine) RevokeAppGrant(state State, grantID, actorID string) (State, []Event, error) {
	i := state.appGrantIndex(grantID)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	from := state.AppGrants[i].Status
	if from != AppGrantApproved && from != AppGrantActive {
		return state, nil, ErrAppGrantInvalid
	}
	return m.transitionAppGrant(state, grantID, from, AppGrantRevoked, "app.grant_revoked", actorID, false)
}
func (m *Machine) ExpireAppGrant(state State, grantID, actorID string) (State, []Event, error) {
	i := state.appGrantIndex(grantID)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	value := state.AppGrants[i]
	if value.Status != AppGrantApproved && value.Status != AppGrantActive {
		return state, nil, ErrAppGrantInvalid
	}
	if m.now().Before(value.ExpiresAt) {
		return state, nil, ErrAppGrantInvalid
	}
	return m.transitionAppGrant(state, grantID, value.Status, AppGrantExpired, "app.grant_expired", actorID, true)
}
func (m *Machine) transitionAppGrant(state State, grantID string, from, to AppGrantStatus, action, actorID string, allowExpired bool) (State, []Event, error) {
	i := state.appGrantIndex(grantID)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	value := state.AppGrants[i]
	if value.Status != from || (!allowExpired && !m.now().Before(value.ExpiresAt)) {
		return state, nil, ErrAppGrantInvalid
	}
	next := state.Clone()
	next.Version++
	next.AppGrants[i].Status = to
	next.AppGrants[i].UpdatedAt = m.now()
	next.AppGrants[i].Version++
	return next, []Event{m.event(action, value.ConsumerTenantID, value.ID, actorID, nil)}, nil
}

func (m *Machine) event(eventType, tenantID, aggregateID, actorID string, data map[string][]string) Event {
	return Event{Type: eventType, TenantID: tenantID, AggregateID: aggregateID, ActorID: actorID, At: m.now(), Data: data}
}

func (s State) appIndex(id string) int {
	for i := range s.Apps {
		if s.Apps[i].ID == id {
			return i
		}
	}
	return -1
}

func (s State) installationIndex(tenantID, appID string) int {
	for i := range s.Installations {
		if s.Installations[i].TenantID == tenantID && s.Installations[i].AppID == appID {
			return i
		}
	}
	return -1
}

func (s State) delegationIndex(id string) int {
	for i := range s.Delegations {
		if s.Delegations[i].ID == id {
			return i
		}
	}
	return -1
}

func (s State) appGrantIndex(id string) int {
	for i := range s.AppGrants {
		if s.AppGrants[i].ID == strings.TrimSpace(id) {
			return i
		}
	}
	return -1
}

func findTenant(state tenant.State, tenantID string) int {
	for i := range state.Tenants {
		if state.Tenants[i].ID == tenantID {
			return i
		}
	}
	return -1
}

func findProject(state tenant.State, tenantID, projectID string) int {
	for i := range state.Projects {
		if state.Projects[i].TenantID == tenantID && state.Projects[i].ID == projectID {
			return i
		}
	}
	return -1
}

func unique(values []string) []string {
	set := make(map[string]bool, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			set[value] = true
		}
	}
	out := make([]string, 0, len(set))
	for value := range set {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func subset(values, allowed []string) bool {
	set := make(map[string]bool, len(allowed))
	for _, value := range allowed {
		set[value] = true
	}
	for _, value := range values {
		if !set[value] {
			return false
		}
	}
	return true
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func sortInstallations(values []Installation) {
	sort.Slice(values, func(i, j int) bool {
		if values[i].TenantID == values[j].TenantID {
			return values[i].AppID < values[j].AppID
		}
		return values[i].TenantID < values[j].TenantID
	})
}

func filterDelegations(values []Delegation, keep func(Delegation) bool) []Delegation {
	out := make([]Delegation, 0, len(values))
	for _, value := range values {
		if keep(value) {
			out = append(out, value)
		}
	}
	return out
}
