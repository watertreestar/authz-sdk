package tenant

import authorization "github.com/watertreestar/authz-sdk/authz"

// State is a serializable authorization aggregate snapshot.
// Transition functions always clone their input and never mutate it.
type State struct {
	Version     uint64           `json:"version"`
	Tenants     []Tenant         `json:"tenants,omitempty"`
	Projects    []Project        `json:"projects,omitempty"`
	Roles       []Role           `json:"roles,omitempty"`
	Assignments []RoleAssignment `json:"assignments,omitempty"`
}

func (s State) Clone() State {
	out := State{Version: s.Version}
	out.Tenants = make([]Tenant, len(s.Tenants))
	for i, value := range s.Tenants {
		out.Tenants[i] = cloneTenant(value)
	}
	out.Projects = append([]Project(nil), s.Projects...)
	out.Roles = make([]Role, len(s.Roles))
	for i, value := range s.Roles {
		out.Roles[i] = cloneRole(value)
	}
	out.Assignments = append([]RoleAssignment(nil), s.Assignments...)
	return out
}

func cloneTenant(value Tenant) Tenant {
	value.EntitledModules = append([]string(nil), value.EntitledModules...)
	return value
}

func cloneRole(value Role) Role {
	value.ParentIDs = append([]string(nil), value.ParentIDs...)
	value.Modules = append([]string(nil), value.Modules...)
	value.Features = append([]string(nil), value.Features...)
	policies := value.Policies
	value.Policies = make([]Policy, len(policies))
	for i, policy := range policies {
		value.Policies[i] = clonePolicy(policy)
	}
	return value
}

func clonePolicy(value Policy) Policy {
	conditions := value.Conditions
	value.Conditions = make([]Condition, len(conditions))
	for i, condition := range conditions {
		condition.Values = append([]string(nil), condition.Values...)
		value.Conditions[i] = condition
	}
	constraints := value.Constraints
	value.Constraints = make([]authorization.Constraint, len(constraints))
	for i, constraint := range constraints {
		attributes := make(map[string]any, len(constraint.Attributes))
		for key, item := range constraint.Attributes {
			if values, ok := item.([]string); ok {
				attributes[key] = append([]string(nil), values...)
			} else {
				attributes[key] = item
			}
		}
		constraint.Attributes = attributes
		value.Constraints[i] = constraint
	}
	return value
}

func (s State) tenantIndex(id string) int {
	for i := range s.Tenants {
		if s.Tenants[i].ID == id {
			return i
		}
	}
	return -1
}

func (s State) projectIndex(tenantID, id string) int {
	for i := range s.Projects {
		if s.Projects[i].TenantID == tenantID && s.Projects[i].ID == id {
			return i
		}
	}
	return -1
}

// roleIndex resolves a role by its unique (TenantID, ID) key.
// Role.AppID is an attribute of the role and does not create separate role namespaces.
func (s State) roleIndex(tenantID, id string) int {
	for i := range s.Roles {
		if s.Roles[i].TenantID == tenantID && s.Roles[i].ID == id {
			return i
		}
	}
	return -1
}

func assignmentEqual(left, right RoleAssignment) bool {
	return left.TenantID == right.TenantID && left.ProjectID == right.ProjectID &&
		left.SubjectType == right.SubjectType && left.SubjectID == right.SubjectID && left.RoleID == right.RoleID
}
