package grant

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

var (
	ErrInvalidGrant = sdkerr.New(sdkerr.CodeStateInvalid, sdkerr.ClassInvalidArgument, "invalid grant")
	ErrRoleNotFound = sdkerr.New(sdkerr.CodeStateNotFound, sdkerr.ClassNotFound, "role not found")
	ErrRoleCycle    = sdkerr.New(sdkerr.CodeStateConflict, sdkerr.ClassFailedPrecondition, "role inheritance cycle")
)

type MemoryStore struct {
	mu              sync.RWMutex
	roles           map[string]Role
	rolePermissions map[string]map[string]struct{}
	subjectRoles    map[string]map[string]struct{}
	subjectGrants   map[string]map[string]struct{}
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		roles:           make(map[string]Role),
		rolePermissions: make(map[string]map[string]struct{}),
		subjectRoles:    make(map[string]map[string]struct{}),
		subjectGrants:   make(map[string]map[string]struct{}),
	}
}

func (s *MemoryStore) PutRole(_ context.Context, role Role) error {
	role.ID = strings.TrimSpace(role.ID)
	role.TenantID = strings.TrimSpace(role.TenantID)
	role.Name = strings.TrimSpace(role.Name)
	role.ParentIDs = unique(role.ParentIDs)
	if role.ID == "" || role.TenantID == "" || role.Name == "" {
		return fmt.Errorf("%w: role id, tenant id and name are required", ErrInvalidGrant)
	}
	for _, parentID := range role.ParentIDs {
		if parentID == role.ID {
			return fmt.Errorf("%w: %s", ErrRoleCycle, role.ID)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, parentID := range role.ParentIDs {
		if _, ok := s.roles[roleKey(role.TenantID, parentID)]; !ok {
			return fmt.Errorf("%w: %s", ErrRoleNotFound, parentID)
		}
	}
	key := roleKey(role.TenantID, role.ID)
	previous, hadPrevious := s.roles[key]
	s.roles[key] = role
	if cycle := s.findRoleCycleLocked(role.TenantID); len(cycle) > 0 {
		if hadPrevious {
			s.roles[key] = previous
		} else {
			delete(s.roles, key)
		}
		return fmt.Errorf("%w: %s", ErrRoleCycle, strings.Join(cycle, " -> "))
	}
	return nil
}

func (s *MemoryStore) DeleteRole(_ context.Context, tenantID, roleID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := roleKey(tenantID, roleID)
	delete(s.roles, key)
	delete(s.rolePermissions, key)
	for subject, roles := range s.subjectRoles {
		delete(roles, key)
		if len(roles) == 0 {
			delete(s.subjectRoles, subject)
		}
	}
	return nil
}

func (s *MemoryStore) AttachPermission(_ context.Context, assignment RolePermission) error {
	assignment.TenantID = strings.TrimSpace(assignment.TenantID)
	assignment.RoleID = strings.TrimSpace(assignment.RoleID)
	assignment.Permission = strings.TrimSpace(assignment.Permission)
	if assignment.TenantID == "" || assignment.RoleID == "" || assignment.Permission == "" {
		return fmt.Errorf("%w: tenant, role and permission are required", ErrInvalidGrant)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := roleKey(assignment.TenantID, assignment.RoleID)
	if _, ok := s.roles[key]; !ok {
		return fmt.Errorf("%w: %s", ErrRoleNotFound, assignment.RoleID)
	}
	addSet(s.rolePermissions, key, assignment.Permission)
	return nil
}

func (s *MemoryStore) AssignRole(_ context.Context, assignment SubjectRole) error {
	assignment.TenantID = strings.TrimSpace(assignment.TenantID)
	assignment.SubjectType = strings.TrimSpace(assignment.SubjectType)
	assignment.SubjectID = strings.TrimSpace(assignment.SubjectID)
	assignment.RoleID = strings.TrimSpace(assignment.RoleID)
	if assignment.TenantID == "" || assignment.SubjectType == "" || assignment.SubjectID == "" || assignment.RoleID == "" {
		return fmt.Errorf("%w: tenant, subject and role are required", ErrInvalidGrant)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	role := roleKey(assignment.TenantID, assignment.RoleID)
	if _, ok := s.roles[role]; !ok {
		return fmt.Errorf("%w: %s", ErrRoleNotFound, assignment.RoleID)
	}
	addSet(s.subjectRoles, subjectKey(assignment.TenantID, assignment.SubjectType, assignment.SubjectID), role)
	return nil
}

func (s *MemoryStore) GrantSubject(_ context.Context, grant SubjectGrant) error {
	grant.TenantID = strings.TrimSpace(grant.TenantID)
	grant.SubjectType = strings.TrimSpace(grant.SubjectType)
	grant.SubjectID = strings.TrimSpace(grant.SubjectID)
	grant.Permission = strings.TrimSpace(grant.Permission)
	if grant.TenantID == "" || grant.SubjectType == "" || grant.SubjectID == "" || grant.Permission == "" {
		return fmt.Errorf("%w: tenant, subject and permission are required", ErrInvalidGrant)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	addSet(s.subjectGrants, subjectKey(grant.TenantID, grant.SubjectType, grant.SubjectID), grant.Permission)
	return nil
}

func (s *MemoryStore) EffectivePermissions(_ context.Context, tenantID, subjectType, subjectID string, expander PermissionExpander) ([]string, error) {
	if strings.TrimSpace(tenantID) == "" || strings.TrimSpace(subjectType) == "" || strings.TrimSpace(subjectID) == "" {
		return nil, fmt.Errorf("%w: tenant and subject are required", ErrInvalidGrant)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	permissions := make(map[string]struct{})
	subject := subjectKey(tenantID, subjectType, subjectID)
	for permission := range s.subjectGrants[subject] {
		permissions[permission] = struct{}{}
	}
	visited := make(map[string]struct{})
	var collectRole func(string)
	collectRole = func(key string) {
		if _, ok := visited[key]; ok {
			return
		}
		visited[key] = struct{}{}
		for permission := range s.rolePermissions[key] {
			permissions[permission] = struct{}{}
		}
		role, ok := s.roles[key]
		if !ok {
			return
		}
		for _, parentID := range role.ParentIDs {
			collectRole(roleKey(tenantID, parentID))
		}
	}
	for role := range s.subjectRoles[subject] {
		collectRole(role)
	}

	direct := setKeys(permissions)
	if len(direct) == 0 || expander == nil {
		return direct, nil
	}
	return expander.Expand(direct...)
}

func (s *MemoryStore) findRoleCycleLocked(tenantID string) []string {
	const (
		unvisited = iota
		visiting
		visited
	)
	state := make(map[string]int)
	stack := make([]string, 0)
	var visit func(string) []string
	visit = func(key string) []string {
		state[key] = visiting
		stack = append(stack, key)
		role := s.roles[key]
		for _, parentID := range role.ParentIDs {
			parentKey := roleKey(tenantID, parentID)
			if state[parentKey] == visiting {
				for i, item := range stack {
					if item == parentKey {
						cycle := append(append([]string{}, stack[i:]...), parentKey)
						for j := range cycle {
							cycle[j] = s.roles[cycle[j]].ID
						}
						return cycle
					}
				}
			}
			if state[parentKey] == unvisited {
				if cycle := visit(parentKey); len(cycle) > 0 {
					return cycle
				}
			}
		}
		stack = stack[:len(stack)-1]
		state[key] = visited
		return nil
	}
	for key, role := range s.roles {
		if role.TenantID == tenantID && state[key] == unvisited {
			if cycle := visit(key); len(cycle) > 0 {
				return cycle
			}
		}
	}
	return nil
}

func roleKey(tenantID, roleID string) string {
	return tenantID + "\x00" + roleID
}

func subjectKey(tenantID, subjectType, subjectID string) string {
	return tenantID + "\x00" + subjectType + "\x00" + subjectID
}

func addSet(values map[string]map[string]struct{}, key, value string) {
	set := values[key]
	if set == nil {
		set = make(map[string]struct{})
		values[key] = set
	}
	set[value] = struct{}{}
}

func unique(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func setKeys(values map[string]struct{}) []string {
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}
