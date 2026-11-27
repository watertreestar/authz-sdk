package tenant

import (
	"fmt"
	"sort"
	"strings"
	"time"

	core "github.com/watertreestar/authz-sdk"
	authorization "github.com/watertreestar/authz-sdk/authz"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

var (
	ErrInvalid            = sdkerr.New(sdkerr.CodeStateInvalid, sdkerr.ClassInvalidArgument, "tenant: invalid state transition")
	ErrNotFound           = sdkerr.New(sdkerr.CodeStateNotFound, sdkerr.ClassNotFound, "tenant: aggregate not found")
	ErrConflict           = sdkerr.New(sdkerr.CodeStateConflict, sdkerr.ClassConflict, "tenant: aggregate conflict")
	ErrDependencyConflict = sdkerr.New(sdkerr.CodeStateConflict, sdkerr.ClassFailedPrecondition, "tenant: dependency conflict")
	ErrTenantBoundary     = sdkerr.New(sdkerr.CodeAuthTenantBoundary, sdkerr.ClassPermissionDenied, "tenant: tenant boundary violation")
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

func (m *Machine) CreateTenant(state State, tenant Tenant, actorID string) (State, []Event, error) {
	tenant.ID = strings.TrimSpace(tenant.ID)
	tenant.Name = strings.TrimSpace(tenant.Name)
	if tenant.ID == "" || tenant.Name == "" {
		return state, nil, fmt.Errorf("%w: tenant id and name are required", ErrInvalid)
	}
	if state.tenantIndex(tenant.ID) >= 0 {
		return state, nil, fmt.Errorf("%w: tenant %s", ErrConflict, tenant.ID)
	}
	if tenant.Status == "" {
		tenant.Status = StatusActive
	}
	if tenant.Status != StatusActive && tenant.Status != StatusSuspended {
		return state, nil, fmt.Errorf("%w: invalid tenant status %q", ErrInvalid, tenant.Status)
	}
	if len(tenant.EntitledModules) > 0 {
		expanded, err := m.registry.ExpandModules(tenant.EntitledModules...)
		if err != nil {
			return state, nil, err
		}
		tenant.EntitledModules = expanded
	}
	if tenant.CreatedAt.IsZero() {
		tenant.CreatedAt = m.now()
	}
	next := state.Clone()
	next.Version++
	next.Tenants = append(next.Tenants, cloneTenant(tenant))
	sort.Slice(next.Tenants, func(i, j int) bool { return next.Tenants[i].ID < next.Tenants[j].ID })
	return next, []Event{m.event("tenant.created", tenant.ID, "tenant", tenant.ID, actorID, nil)}, nil
}

func (m *Machine) SetTenantStatus(state State, tenantID string, status Status, actorID string) (State, []Event, error) {
	index := state.tenantIndex(tenantID)
	if index < 0 {
		return state, nil, fmt.Errorf("%w: tenant %s", ErrNotFound, tenantID)
	}
	if status != StatusActive && status != StatusSuspended && status != StatusDeleted {
		return state, nil, fmt.Errorf("%w: invalid tenant status %q", ErrInvalid, status)
	}
	next := state.Clone()
	next.Version++
	next.Tenants[index].Status = status
	return next, []Event{m.event("tenant.status_changed", tenantID, "tenant", tenantID, actorID, map[string][]string{"status": {string(status)}})}, nil
}

func (m *Machine) CreateProject(state State, project Project, actorID string) (State, []Event, error) {
	project.ID = strings.TrimSpace(project.ID)
	project.TenantID = strings.TrimSpace(project.TenantID)
	project.Name = strings.TrimSpace(project.Name)
	if project.ID == "" || project.TenantID == "" || project.Name == "" {
		return state, nil, fmt.Errorf("%w: project id, tenant id and name are required", ErrInvalid)
	}
	if state.tenantIndex(project.TenantID) < 0 {
		return state, nil, fmt.Errorf("%w: tenant %s", ErrNotFound, project.TenantID)
	}
	if state.projectIndex(project.TenantID, project.ID) >= 0 {
		return state, nil, fmt.Errorf("%w: project %s", ErrConflict, project.ID)
	}
	if project.Status == "" {
		project.Status = StatusActive
	}
	if project.Status != StatusActive && project.Status != StatusSuspended {
		return state, nil, fmt.Errorf("%w: invalid project status %q", ErrInvalid, project.Status)
	}
	if project.CreatedAt.IsZero() {
		project.CreatedAt = m.now()
	}
	next := state.Clone()
	next.Version++
	next.Projects = append(next.Projects, project)
	sort.Slice(next.Projects, func(i, j int) bool {
		if next.Projects[i].TenantID == next.Projects[j].TenantID {
			return next.Projects[i].ID < next.Projects[j].ID
		}
		return next.Projects[i].TenantID < next.Projects[j].TenantID
	})
	return next, []Event{m.event("project.created", project.TenantID, "project", project.ID, actorID, nil)}, nil
}

func (m *Machine) SetProjectStatus(state State, tenantID, projectID string, status Status, actorID string) (State, []Event, error) {
	index := state.projectIndex(tenantID, projectID)
	if index < 0 {
		return state, nil, fmt.Errorf("%w: project %s", ErrNotFound, projectID)
	}
	if status != StatusActive && status != StatusSuspended && status != StatusDeleted {
		return state, nil, fmt.Errorf("%w: invalid project status %q", ErrInvalid, status)
	}
	next := state.Clone()
	next.Version++
	next.Projects[index].Status = status
	return next, []Event{m.event("project.status_changed", tenantID, "project", projectID, actorID, map[string][]string{"status": {string(status)}})}, nil
}

func (m *Machine) PutRole(state State, role Role, actorID string) (State, []Event, error) {
	role.ID = strings.TrimSpace(role.ID)
	role.TenantID = strings.TrimSpace(role.TenantID)
	role.AppID = strings.TrimSpace(role.AppID)
	role.Name = strings.TrimSpace(role.Name)
	role.ParentIDs = unique(role.ParentIDs)
	role.Modules = unique(role.Modules)
	role.Features = unique(role.Features)
	if role.ID == "" || role.TenantID == "" || role.Name == "" {
		return state, nil, fmt.Errorf("%w: role id, tenant id and name are required", ErrInvalid)
	}
	if strings.ContainsAny(role.AppID, "*?") {
		return state, nil, fmt.Errorf("%w: role app_id cannot contain wildcards", ErrInvalid)
	}
	if state.tenantIndex(role.TenantID) < 0 {
		return state, nil, fmt.Errorf("%w: tenant %s", ErrNotFound, role.TenantID)
	}
	for _, parentID := range role.ParentIDs {
		if parentID == role.ID {
			return state, nil, fmt.Errorf("%w: role cannot inherit itself", ErrInvalid)
		}
		parentIndex := state.roleIndex(role.TenantID, parentID)
		if parentIndex < 0 {
			return state, nil, fmt.Errorf("%w: parent role %s", ErrNotFound, parentID)
		}
		if state.Roles[parentIndex].AppID != role.AppID {
			return state, nil, fmt.Errorf("%w: role %s (app %q) cannot inherit parent role %s (app %q)", ErrInvalid, role.ID, role.AppID, parentID, state.Roles[parentIndex].AppID)
		}
	}
	if existingIndex := state.roleIndex(role.TenantID, role.ID); existingIndex >= 0 && state.Roles[existingIndex].AppID != role.AppID {
		for _, candidate := range state.Roles {
			if candidate.TenantID == role.TenantID && contains(candidate.ParentIDs, role.ID) && candidate.AppID != role.AppID {
				return state, nil, fmt.Errorf("%w: child role %s (app %q) cannot inherit role %s with app %q", ErrInvalid, candidate.ID, candidate.AppID, role.ID, role.AppID)
			}
		}
	}
	tenant := state.Tenants[state.tenantIndex(role.TenantID)]
	entitlements := stringSet(tenant.EntitledModules)
	if len(role.Modules) > 0 {
		expanded, err := m.registry.ExpandModules(role.Modules...)
		if err != nil {
			return state, nil, err
		}
		for _, module := range expanded {
			if !entitlements[module] {
				return state, nil, fmt.Errorf("%w: module %s is not entitled", ErrInvalid, module)
			}
		}
		role.Modules = expanded
	}
	if len(role.Features) > 0 {
		for _, featureCode := range role.Features {
			feature, exists := m.registry.Feature(featureCode)
			if !exists {
				return state, nil, fmt.Errorf("%w: feature %s", core.ErrUnknownFeature, featureCode)
			}
			if feature.Module != "" && !entitlements[feature.Module] {
				return state, nil, fmt.Errorf("%w: feature %s belongs to unentitled module %s", ErrInvalid, featureCode, feature.Module)
			}
		}
		expanded, err := m.registry.ExpandFeatures(role.Features...)
		if err != nil {
			return state, nil, err
		}
		role.Features = expanded
	}
	for _, policy := range role.Policies {
		if err := m.validatePolicy(policy); err != nil {
			return state, nil, err
		}
	}
	if role.CreatedAt.IsZero() {
		role.CreatedAt = m.now()
	}
	next := state.Clone()
	index := next.roleIndex(role.TenantID, role.ID)
	eventType := "role.created"
	if index >= 0 {
		next.Roles[index] = cloneRole(role)
		eventType = "role.updated"
	} else {
		next.Roles = append(next.Roles, cloneRole(role))
	}
	if cycle := roleCycle(next, role.TenantID); len(cycle) > 0 {
		return state, nil, fmt.Errorf("%w: role inheritance cycle %s", ErrConflict, strings.Join(cycle, " -> "))
	}
	next.Version++
	sortRoles(next.Roles)
	var eventData map[string][]string
	if role.AppID != "" {
		eventData = map[string][]string{"app_id": {role.AppID}}
	}
	return next, []Event{m.event(eventType, role.TenantID, "role", role.ID, actorID, eventData)}, nil
}

// DeleteRole removes a role from the tenant state.
// If any other role in the tenant references roleID in ParentIDs, deletion is
// always rejected with ErrDependencyConflict (even when force is true) so
// descendant permissions cannot change silently.
// If assignments still reference roleID, deletion fails with ErrConflict unless
// force is true, in which case all matching assignments are atomically removed
// in the same state transition.
func (m *Machine) DeleteRole(state State, tenantID, roleID string, force bool, actorID string) (State, []Event, error) {
	tenantID = strings.TrimSpace(tenantID)
	roleID = strings.TrimSpace(roleID)
	if tenantID == "" || roleID == "" {
		return state, nil, fmt.Errorf("%w: tenant id and role id are required", ErrInvalid)
	}
	if state.tenantIndex(tenantID) < 0 {
		return state, nil, fmt.Errorf("%w: tenant %s", ErrNotFound, tenantID)
	}
	roleIndex := state.roleIndex(tenantID, roleID)
	if roleIndex < 0 {
		return state, nil, fmt.Errorf("%w: role %s", ErrNotFound, roleID)
	}
	children := make([]string, 0)
	for _, candidate := range state.Roles {
		if candidate.TenantID == tenantID && candidate.ID != roleID && contains(candidate.ParentIDs, roleID) {
			children = append(children, candidate.ID)
		}
	}
	if len(children) > 0 {
		sort.Strings(children)
		return state, nil, fmt.Errorf("%w: roles %v inherit from %s", ErrDependencyConflict, children, roleID)
	}
	removedAssignments := make([]string, 0)
	for _, ass := range state.Assignments {
		if ass.TenantID == tenantID && ass.RoleID == roleID {
			removedAssignments = append(removedAssignments, assignmentKey(ass))
		}
	}
	if len(removedAssignments) > 0 && !force {
		return state, nil, fmt.Errorf("%w: role %s still has %d assignment(s)", ErrConflict, roleID, len(removedAssignments))
	}
	next := state.Clone()
	deletedRole := next.Roles[roleIndex]
	next.Roles = append(next.Roles[:roleIndex], next.Roles[roleIndex+1:]...)
	if len(removedAssignments) > 0 {
		kept := next.Assignments[:0]
		for _, ass := range next.Assignments {
			if ass.TenantID == tenantID && ass.RoleID == roleID {
				continue
			}
			kept = append(kept, ass)
		}
		next.Assignments = kept
	}
	next.Version++
	data := map[string][]string{}
	if deletedRole.AppID != "" {
		data["app_id"] = []string{deletedRole.AppID}
	}
	if len(removedAssignments) > 0 {
		sort.Strings(removedAssignments)
		data["assignments_removed"] = removedAssignments
	}
	if len(data) == 0 {
		data = nil
	}
	return next, []Event{m.event("role.deleted", tenantID, "role", roleID, actorID, data)}, nil
}

func (m *Machine) EntitleModule(state State, tenantID, moduleCode, actorID string) (State, []Event, error) {
	index := state.tenantIndex(tenantID)
	if index < 0 {
		return state, nil, fmt.Errorf("%w: tenant %s", ErrNotFound, tenantID)
	}
	expanded, err := m.registry.ExpandModules(moduleCode)
	if err != nil {
		return state, nil, err
	}
	next := state.Clone()
	before := stringSet(next.Tenants[index].EntitledModules)
	next.Tenants[index].EntitledModules = unionSorted(next.Tenants[index].EntitledModules, expanded)
	added := difference(next.Tenants[index].EntitledModules, before)
	if len(added) == 0 {
		return state, nil, nil
	}
	next.Version++
	return next, []Event{m.event("tenant.modules_entitled", tenantID, "tenant", tenantID, actorID, map[string][]string{"modules": added})}, nil
}

func (m *Machine) RevokeEntitlement(state State, tenantID, moduleCode string, force bool, actorID string) (State, []Event, error) {
	index := state.tenantIndex(tenantID)
	if index < 0 {
		return state, nil, fmt.Errorf("%w: tenant %s", ErrNotFound, tenantID)
	}
	enabled := state.Tenants[index].EntitledModules
	if !contains(enabled, moduleCode) {
		return state, nil, fmt.Errorf("%w: module %s is not entitled", ErrInvalid, moduleCode)
	}
	plan, conflicts, err := m.registry.PlanModuleRevocation(enabled, []string{moduleCode}, force)
	if err != nil {
		return state, nil, err
	}
	if len(conflicts) > 0 {
		return state, nil, fmt.Errorf("%w: modules %v depend on %s", ErrDependencyConflict, conflicts, moduleCode)
	}
	removed := stringSet(plan)
	next := state.Clone()
	next.Tenants[index].EntitledModules = filter(next.Tenants[index].EntitledModules, func(value string) bool { return !removed[value] })
	changedRoles := make([]string, 0)
	removedFeatures := make(map[string]bool)
	for _, feature := range m.registry.Metadata().Features {
		if removed[feature.Module] {
			removedFeatures[feature.Code] = true
		}
	}
	for i := range next.Roles {
		if next.Roles[i].TenantID != tenantID {
			continue
		}
		filtered := filter(next.Roles[i].Modules, func(value string) bool { return !removed[value] })
		featurePlan := make([]string, 0)
		for _, feature := range next.Roles[i].Features {
			if removedFeatures[feature] {
				featurePlan = append(featurePlan, feature)
			}
		}
		if len(featurePlan) > 0 {
			featurePlan, _, err = m.registry.PlanFeatureRevocation(next.Roles[i].Features, featurePlan, true)
			if err != nil {
				return state, nil, err
			}
		}
		featureRemoval := stringSet(featurePlan)
		filteredFeatures := filter(next.Roles[i].Features, func(value string) bool { return !featureRemoval[value] })
		if len(filtered) != len(next.Roles[i].Modules) || len(filteredFeatures) != len(next.Roles[i].Features) {
			next.Roles[i].Modules = filtered
			next.Roles[i].Features = filteredFeatures
			changedRoles = append(changedRoles, next.Roles[i].ID)
		}
	}
	next.Version++
	return next, []Event{m.event("tenant.modules_revoked", tenantID, "tenant", tenantID, actorID, map[string][]string{"modules": plan, "roles_changed": unique(changedRoles)})}, nil
}

func (m *Machine) GrantRoleModule(state State, tenantID, roleID, moduleCode, actorID string) (State, []Event, error) {
	roleIndex := state.roleIndex(tenantID, roleID)
	if roleIndex < 0 {
		return state, nil, fmt.Errorf("%w: role %s", ErrNotFound, roleID)
	}
	tenantIndex := state.tenantIndex(tenantID)
	if tenantIndex < 0 {
		return state, nil, fmt.Errorf("%w: tenant %s", ErrNotFound, tenantID)
	}
	expanded, err := m.registry.ExpandModules(moduleCode)
	if err != nil {
		return state, nil, err
	}
	entitled := stringSet(state.Tenants[tenantIndex].EntitledModules)
	for _, module := range expanded {
		if !entitled[module] {
			return state, nil, fmt.Errorf("%w: module %s is not entitled", ErrInvalid, module)
		}
	}
	next := state.Clone()
	before := stringSet(next.Roles[roleIndex].Modules)
	next.Roles[roleIndex].Modules = unionSorted(next.Roles[roleIndex].Modules, expanded)
	added := difference(next.Roles[roleIndex].Modules, before)
	if len(added) == 0 {
		return state, nil, nil
	}
	next.Version++
	return next, []Event{m.event("role.modules_granted", tenantID, "role", roleID, actorID, map[string][]string{"modules": added})}, nil
}

func (m *Machine) RevokeRoleModule(state State, tenantID, roleID, moduleCode string, force bool, actorID string) (State, []Event, error) {
	index := state.roleIndex(tenantID, roleID)
	if index < 0 {
		return state, nil, fmt.Errorf("%w: role %s", ErrNotFound, roleID)
	}
	enabled := state.Roles[index].Modules
	if !contains(enabled, moduleCode) {
		return state, nil, fmt.Errorf("%w: module %s is not granted", ErrInvalid, moduleCode)
	}
	plan, conflicts, err := m.registry.PlanModuleRevocation(enabled, []string{moduleCode}, force)
	if err != nil {
		return state, nil, err
	}
	if len(conflicts) > 0 {
		return state, nil, fmt.Errorf("%w: modules %v depend on %s", ErrDependencyConflict, conflicts, moduleCode)
	}
	removed := stringSet(plan)
	next := state.Clone()
	next.Roles[index].Modules = filter(next.Roles[index].Modules, func(value string) bool { return !removed[value] })
	next.Version++
	return next, []Event{m.event("role.modules_revoked", tenantID, "role", roleID, actorID, map[string][]string{"modules": plan})}, nil
}

func (m *Machine) GrantRoleFeature(state State, tenantID, roleID, featureCode, actorID string) (State, []Event, error) {
	roleIndex := state.roleIndex(tenantID, roleID)
	if roleIndex < 0 {
		return state, nil, fmt.Errorf("%w: role %s", ErrNotFound, roleID)
	}
	feature, exists := m.registry.Feature(featureCode)
	if !exists {
		return state, nil, fmt.Errorf("%w: %s", core.ErrUnknownFeature, featureCode)
	}
	tenantIndex := state.tenantIndex(tenantID)
	if tenantIndex < 0 {
		return state, nil, fmt.Errorf("%w: tenant %s", ErrNotFound, tenantID)
	}
	tenant := state.Tenants[tenantIndex]
	if feature.Module != "" && !contains(tenant.EntitledModules, feature.Module) {
		return state, nil, fmt.Errorf("%w: feature %s belongs to unentitled module %s", ErrInvalid, featureCode, feature.Module)
	}
	expanded, err := m.registry.ExpandFeatures(featureCode)
	if err != nil {
		return state, nil, err
	}
	next := state.Clone()
	before := stringSet(next.Roles[roleIndex].Features)
	next.Roles[roleIndex].Features = unionSorted(next.Roles[roleIndex].Features, expanded)
	added := difference(next.Roles[roleIndex].Features, before)
	if len(added) == 0 {
		return state, nil, nil
	}
	next.Version++
	return next, []Event{m.event("role.features_granted", tenantID, "role", roleID, actorID, map[string][]string{"features": added})}, nil
}

func (m *Machine) RevokeRoleFeature(state State, tenantID, roleID, featureCode string, force bool, actorID string) (State, []Event, error) {
	index := state.roleIndex(tenantID, roleID)
	if index < 0 {
		return state, nil, fmt.Errorf("%w: role %s", ErrNotFound, roleID)
	}
	role := state.Roles[index]
	owned := m.moduleFeatures(role.Modules)
	if owned[featureCode] {
		return state, nil, fmt.Errorf("%w: feature %s is provided by a granted module", ErrInvalid, featureCode)
	}
	if !contains(role.Features, featureCode) {
		return state, nil, fmt.Errorf("%w: feature %s is not directly granted", ErrInvalid, featureCode)
	}
	plan, conflicts, err := m.registry.PlanFeatureRevocation(role.Features, []string{featureCode}, force)
	if err != nil {
		return state, nil, err
	}
	if len(conflicts) > 0 {
		return state, nil, fmt.Errorf("%w: features %v depend on %s", ErrDependencyConflict, conflicts, featureCode)
	}
	removed := stringSet(plan)
	next := state.Clone()
	next.Roles[index].Features = filter(next.Roles[index].Features, func(value string) bool { return !removed[value] })
	next.Version++
	return next, []Event{m.event("role.features_revoked", tenantID, "role", roleID, actorID, map[string][]string{"features": plan})}, nil
}

func (m *Machine) AssignRole(state State, assignment RoleAssignment, actorID string) (State, []Event, error) {
	assignment.TenantID = strings.TrimSpace(assignment.TenantID)
	assignment.ProjectID = strings.TrimSpace(assignment.ProjectID)
	assignment.SubjectType = strings.TrimSpace(assignment.SubjectType)
	assignment.SubjectID = strings.TrimSpace(assignment.SubjectID)
	assignment.RoleID = strings.TrimSpace(assignment.RoleID)
	if assignment.TenantID == "" || assignment.SubjectType == "" || assignment.SubjectID == "" || assignment.RoleID == "" {
		return state, nil, fmt.Errorf("%w: tenant, subject type, subject id and role are required", ErrInvalid)
	}
	roleIdx := state.roleIndex(assignment.TenantID, assignment.RoleID)
	if roleIdx < 0 {
		return state, nil, fmt.Errorf("%w: role %s", ErrNotFound, assignment.RoleID)
	}
	if assignment.ProjectID != "" && state.projectIndex(assignment.TenantID, assignment.ProjectID) < 0 {
		return state, nil, fmt.Errorf("%w: project %s", ErrNotFound, assignment.ProjectID)
	}
	for _, existing := range state.Assignments {
		if assignmentEqual(existing, assignment) {
			return state, nil, nil
		}
	}
	if assignment.GrantedAt.IsZero() {
		assignment.GrantedAt = m.now()
	}
	next := state.Clone()
	next.Version++
	next.Assignments = append(next.Assignments, assignment)
	sortAssignments(next.Assignments)
	data := map[string][]string{"role": {assignment.RoleID}, "project": {assignment.ProjectID}}
	if appID := state.Roles[roleIdx].AppID; appID != "" {
		data["app_id"] = []string{appID}
	}
	return next, []Event{m.event("role.assigned", assignment.TenantID, "assignment", assignmentKey(assignment), actorID, data)}, nil
}

func (m *Machine) RevokeRole(state State, assignment RoleAssignment, actorID string) (State, []Event, error) {
	next := state.Clone()
	found := false
	filtered := next.Assignments[:0]
	for _, existing := range next.Assignments {
		if assignmentEqual(existing, assignment) {
			found = true
			continue
		}
		filtered = append(filtered, existing)
	}
	if !found {
		return state, nil, nil
	}
	next.Assignments = filtered
	next.Version++
	data := map[string][]string{"role": {assignment.RoleID}, "project": {assignment.ProjectID}}
	if roleIdx := state.roleIndex(assignment.TenantID, assignment.RoleID); roleIdx >= 0 && state.Roles[roleIdx].AppID != "" {
		data["app_id"] = []string{state.Roles[roleIdx].AppID}
	}
	return next, []Event{m.event("role.revoked", assignment.TenantID, "assignment", assignmentKey(assignment), actorID, data)}, nil
}

func (m *Machine) validatePolicy(policy Policy) error {
	policy.Permission = strings.TrimSpace(policy.Permission)
	if policy.Permission == "" || (policy.Effect != EffectAllow && policy.Effect != EffectDeny && policy.Effect != EffectModify) {
		return fmt.Errorf("%w: policy permission and valid effect are required", ErrInvalid)
	}
	if policy.Effect == EffectModify {
		if len(policy.Constraints) == 0 {
			return fmt.Errorf("%w: modify policy requires constraints", ErrInvalid)
		}
		if _, err := authorization.NormalizeConstraints(policy.Constraints); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalid, err)
		}
	} else if len(policy.Constraints) > 0 {
		return fmt.Errorf("%w: constraints require modify effect", ErrInvalid)
	}
	if policy.Permission != "*" && !strings.HasSuffix(policy.Permission, "*") {
		if _, exists := m.registry.Permission(policy.Permission); !exists {
			return fmt.Errorf("%w: %s", core.ErrUnknownPermission, policy.Permission)
		}
	}
	for _, condition := range policy.Conditions {
		if strings.TrimSpace(condition.Attribute) == "" || len(condition.Values) == 0 {
			return fmt.Errorf("%w: condition attribute and values are required", ErrInvalid)
		}
		switch condition.Operator {
		case ConditionEqual, ConditionNotEqual, ConditionIn, ConditionNotIn, ConditionPrefix, ConditionNotPrefix:
		default:
			return fmt.Errorf("%w: unsupported condition operator %q", ErrInvalid, condition.Operator)
		}
	}
	return nil
}

func (m *Machine) moduleFeatures(modules []string) map[string]bool {
	set := stringSet(modules)
	out := make(map[string]bool)
	for _, feature := range m.registry.Metadata().Features {
		if set[feature.Module] {
			out[feature.Code] = true
		}
	}
	return out
}

func (m *Machine) event(eventType, tenantID, aggregateType, aggregateID, actorID string, data map[string][]string) Event {
	return Event{Type: eventType, TenantID: tenantID, AggregateType: aggregateType, AggregateID: aggregateID, ActorID: actorID, At: m.now(), Data: data}
}

func roleCycle(state State, tenantID string) []string {
	roles := make(map[string]Role)
	for _, role := range state.Roles {
		if role.TenantID == tenantID {
			roles[role.ID] = role
		}
	}
	visiting := make(map[string]bool)
	visited := make(map[string]bool)
	stack := make([]string, 0)
	var visit func(string) []string
	visit = func(roleID string) []string {
		if visiting[roleID] {
			for i, value := range stack {
				if value == roleID {
					return append(append([]string(nil), stack[i:]...), roleID)
				}
			}
		}
		if visited[roleID] {
			return nil
		}
		visiting[roleID] = true
		stack = append(stack, roleID)
		for _, parentID := range roles[roleID].ParentIDs {
			if cycle := visit(parentID); len(cycle) > 0 {
				return cycle
			}
		}
		stack = stack[:len(stack)-1]
		visiting[roleID] = false
		visited[roleID] = true
		return nil
	}
	for roleID := range roles {
		if cycle := visit(roleID); len(cycle) > 0 {
			return cycle
		}
	}
	return nil
}

func assignmentKey(value RoleAssignment) string {
	return strings.Join([]string{value.TenantID, value.ProjectID, value.SubjectType, value.SubjectID, value.RoleID}, ":")
}

func sortRoles(roles []Role) {
	sort.Slice(roles, func(i, j int) bool {
		if roles[i].TenantID == roles[j].TenantID {
			return roles[i].ID < roles[j].ID
		}
		return roles[i].TenantID < roles[j].TenantID
	})
}

func sortAssignments(assignments []RoleAssignment) {
	sort.Slice(assignments, func(i, j int) bool { return assignmentKey(assignments[i]) < assignmentKey(assignments[j]) })
}

func unique(values []string) []string {
	set := make(map[string]bool, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			set[value] = true
		}
	}
	return setKeys(set)
}

func unionSorted(left, right []string) []string {
	set := stringSet(left)
	for _, value := range right {
		if value != "" {
			set[value] = true
		}
	}
	return setKeys(set)
}

func difference(values []string, before map[string]bool) []string {
	out := make([]string, 0)
	for _, value := range values {
		if !before[value] {
			out = append(out, value)
		}
	}
	return out
}

func stringSet(values []string) map[string]bool {
	out := make(map[string]bool, len(values))
	for _, value := range values {
		if value != "" {
			out[value] = true
		}
	}
	return out
}

func setKeys(values map[string]bool) []string {
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func filter(values []string, keep func(string) bool) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if keep(value) {
			out = append(out, value)
		}
	}
	return out
}
