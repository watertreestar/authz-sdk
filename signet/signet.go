// Package signet authorizes changes to tenant roles and assignments.
// It is a pure planning layer; trusted authority loading and atomic persistence
// are the host's responsibility. See docs/security/管理授权与角色成员权限.md.
package signet

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/tenant"
)

var (
	ErrDenied      = errors.New("signet: management boundary denied")
	ErrUnsupported = errors.New("signet: unsupported policy model")
	ErrConflict    = errors.New("signet: stale plan or authority")
	ErrInvalid     = errors.New("signet: invalid input")
)

type Operation string

const (
	PutRole    Operation = "put_role"
	AssignRole Operation = "assign_role"
	RevokeRole Operation = "revoke_role"
	DeleteRole Operation = "delete_role"
)

// Subject is tenant-local; both type and ID are required.
type Subject struct {
	Type string
	ID   string
}

// Authority MUST be loaded from trusted host storage after authentication.
// Empty sets grant nothing. No field supports wildcard or unrestricted values.
// EditableRoles, DeletableRoles, AssignableRoles and RevocableRoles are distinct.
type Authority struct {
	ID                   string
	Version              uint64
	TenantID             string
	Actor                Subject
	ExpiresAt            time.Time
	Operations           []Operation
	Subjects             []Subject
	EditableRoles        []string
	DeletableRoles       []string
	AssignableRoles      []string
	RevocableRoles       []string
	GrantablePermissions []string
	RevocablePermissions []string
	// Explicit scope allowlist. Use "" to permit tenant-wide assignments.
	ProjectIDs []string
	// Explicit application allowlist. Empty grants nothing; include "" to
	// permit tenant-wide (app-agnostic) roles. Wildcards are not supported.
	AppIDs []string
}

// Protection is host policy, not editable through role changes. All role
// descendants and affected assigned subjects are checked conservatively.
type Protection struct {
	Roles    []string
	Subjects []Subject
	// Each listed role must retain this many distinct active, tenant-wide
	// direct assignees. No inference from permission codes or inherited roles.
	MinimumAssignees map[string]int
}

// Change describes a single administrative mutation.
// For PutRole, Role is the complete replacement role.
// For DeleteRole, Role.TenantID and Role.ID identify the role to delete (if
// Role.AppID is non-empty it must match the stored role's AppID), and
// ForceDelete permits atomically removing existing assignments of that role.
// For AssignRole and RevokeRole, Assignment specifies the target binding.
type Change struct {
	Operation   Operation
	Role        tenant.Role
	Assignment  tenant.RoleAssignment
	ForceDelete bool
}
type Impact struct {
	Roles              []string
	Subjects           []Subject
	AddedPermissions   []string
	RemovedPermissions []string
}

// Plan is intentionally opaque, process-local and not a client-supplied DTO.
// Do not treat a preview or a serialized next-state as permission to commit.
type Plan struct {
	stateHash     [32]byte
	authorityHash [32]byte
	change        Change
	actor         Subject
	tenantID      string
	impact        Impact
}

func (p *Plan) Impact() Impact {
	if p == nil {
		return Impact{}
	}
	return cloneImpact(p.impact)
}

type Event struct {
	Action           Operation
	AuthorityID      string
	AuthorityVersion uint64
	TenantID         string
	Actor            Subject
	Impact           Impact
	At               time.Time
}
type Result struct {
	State  tenant.State
	Events []tenant.Event
	Audit  Event
}
type Manager struct {
	registry   *core.Registry
	gate       core.SecurityAuthorizer
	protection Protection
	now        func() time.Time
}

// New requires a complete SecurityAuthorizer. It is called at BOTH preparation
// and apply with action iam:<operation> and the actual role/assignment resource.
func New(registry *core.Registry, gate core.SecurityAuthorizer, protection Protection) (*Manager, error) {
	if registry == nil || gate == nil {
		return nil, ErrInvalid
	}
	p := Protection{Roles: slices.Clone(protection.Roles), Subjects: slices.Clone(protection.Subjects), MinimumAssignees: map[string]int{}}
	for role, n := range protection.MinimumAssignees {
		if strings.TrimSpace(role) == "" || n < 1 {
			return nil, ErrInvalid
		}
		p.MinimumAssignees[role] = n
	}
	return &Manager{registry: registry, gate: gate, protection: p, now: time.Now}, nil
}
func fingerprint(v any) ([32]byte, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: non-serializable snapshot", ErrInvalid)
	}
	return sha256.Sum256(data), nil
}
func cloneChange(c Change) Change {
	c.Role = (tenant.State{Roles: []tenant.Role{c.Role}}).Clone().Roles[0]
	return c
}
func cloneImpact(i Impact) Impact {
	i.Roles = slices.Clone(i.Roles)
	i.Subjects = slices.Clone(i.Subjects)
	i.AddedPermissions = slices.Clone(i.AddedPermissions)
	i.RemovedPermissions = slices.Clone(i.RemovedPermissions)
	return i
}
func (m *Manager) Prepare(ctx context.Context, security authn.SecurityContext, state tenant.State, authority Authority, change Change) (*Plan, error) {
	change = cloneChange(change)
	_, _, impact, err := m.evaluate(ctx, security, state, authority, change)
	if err != nil {
		return nil, err
	}
	sh, err := fingerprint(state)
	if err != nil {
		return nil, err
	}
	ah, err := fingerprint(authority)
	if err != nil {
		return nil, err
	}
	return &Plan{stateHash: sh, authorityHash: ah, change: change, actor: authority.Actor, tenantID: authority.TenantID, impact: cloneImpact(impact)}, nil
}

// Apply reauthorizes against the latest trusted snapshots and credential. The
// returned state is NOT persisted. The host must atomically CAS the state AND
// authority/policy versions, save events/audit, and publish all or nothing.
func (m *Manager) Apply(ctx context.Context, security authn.SecurityContext, state tenant.State, authority Authority, plan *Plan) (Result, error) {
	if plan == nil {
		return Result{}, ErrInvalid
	}
	sh, err := fingerprint(state)
	if err != nil {
		return Result{}, err
	}
	ah, err := fingerprint(authority)
	if err != nil {
		return Result{}, err
	}
	if sh != plan.stateHash || ah != plan.authorityHash || authority.Actor != plan.actor || authority.TenantID != plan.tenantID {
		return Result{}, ErrConflict
	}
	next, events, impact, err := m.evaluate(ctx, security, state, authority, plan.change)
	if err != nil {
		return Result{}, err
	}
	return Result{State: next, Events: events, Audit: Event{Action: plan.change.Operation, AuthorityID: authority.ID, AuthorityVersion: authority.Version, TenantID: authority.TenantID, Actor: authority.Actor, Impact: cloneImpact(impact), At: m.now()}}, nil
}
func deny(reason string) error                  { return fmt.Errorf("%w: %s", ErrDenied, reason) }
func subjectOf(a tenant.RoleAssignment) Subject { return Subject{Type: a.SubjectType, ID: a.SubjectID} }
func equalAssignment(a, b tenant.RoleAssignment) bool {
	return a.TenantID == b.TenantID && a.ProjectID == b.ProjectID && a.SubjectType == b.SubjectType && a.SubjectID == b.SubjectID && a.RoleID == b.RoleID
}
func findRole(s tenant.State, tenantID, id string) (tenant.Role, bool) {
	for _, r := range s.Roles {
		if r.TenantID == tenantID && r.ID == id {
			return r, true
		}
	}
	return tenant.Role{}, false
}

// First release supports only explicit, unconditional allow policies and role
// inheritance. Module/feature grants, wildcard actions, deny/modify, conditions
// and constraints are rejected, including when reached via inherited roles.
func (m *Manager) permissions(s tenant.State, tid, id string) ([]string, error) {
	root, ok := findRole(s, tid, id)
	if !ok {
		return nil, fmt.Errorf("%w: missing role %s", ErrInvalid, id)
	}
	rootAppID := root.AppID
	seen := map[string]bool{}
	visiting := map[string]bool{}
	codes := []string{}
	var walk func(string) error
	walk = func(id string) error {
		if visiting[id] {
			return ErrUnsupported
		}
		if seen[id] {
			return nil
		}
		visiting[id] = true
		role, ok := findRole(s, tid, id)
		if !ok {
			return fmt.Errorf("%w: missing role %s", ErrInvalid, id)
		}
		if role.AppID != rootAppID {
			return ErrUnsupported
		}
		if len(role.Modules) > 0 || len(role.Features) > 0 {
			return ErrUnsupported
		}
		for _, p := range role.Policies {
			if p.Effect != tenant.EffectAllow || len(p.Conditions) > 0 || len(p.Constraints) > 0 || strings.ContainsAny(p.Permission, "*?") {
				return ErrUnsupported
			}
			codes = append(codes, p.Permission)
		}
		for _, parent := range role.ParentIDs {
			if err := walk(parent); err != nil {
				return err
			}
		}
		visiting[id] = false
		seen[id] = true
		return nil
	}
	if err := walk(id); err != nil {
		return nil, err
	}
	if len(codes) == 0 {
		return []string{}, nil
	}
	return m.registry.Expand(codes...)
}
func difference(a, b []string) []string {
	out := []string{}
	for _, v := range a {
		if !slices.Contains(b, v) {
			out = append(out, v)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
func subset(a, b []string) bool {
	for _, v := range a {
		if !slices.Contains(b, v) {
			return false
		}
	}
	return true
}
func (m *Manager) evaluate(ctx context.Context, security authn.SecurityContext, state tenant.State, a Authority, c Change) (tenant.State, []tenant.Event, Impact, error) {
	fail := func(err error) (tenant.State, []tenant.Event, Impact, error) {
		return tenant.State{}, nil, Impact{}, err
	}
	now := m.now()
	actor := Subject{string(security.Principal.Type), security.Principal.ID}
	// Delegated administrative operations need an explicit host design; never
	// silently ignore Actor or credential delegation in this first release.
	if a.ID == "" || a.Version == 0 || a.TenantID == "" || a.Actor.ID == "" || a.Actor.Type == "" || actor != a.Actor || security.Principal.TenantID != a.TenantID || !now.Before(a.ExpiresAt) || security.Principal.Actor != nil || security.Credential.DelegationID != "" {
		return fail(deny("invalid, expired or delegated authority"))
	}
	if !slices.Contains(a.Operations, c.Operation) {
		return fail(deny("operation not allowed"))
	}
	roleID, tid := c.Assignment.RoleID, c.Assignment.TenantID
	if c.Operation == PutRole || c.Operation == DeleteRole {
		roleID, tid = c.Role.ID, c.Role.TenantID
	}
	if roleID == "" || roleID != strings.TrimSpace(roleID) || tid != a.TenantID {
		return fail(deny("role/tenant boundary"))
	}
	target := resource.Resource{Kind: "role", ID: roleID, TenantID: tid}
	var oldRole tenant.Role
	var oldRoleExists bool
	switch c.Operation {
	case PutRole:
		if c.Role.AppID != strings.TrimSpace(c.Role.AppID) || strings.ContainsAny(c.Role.AppID, "*?") {
			return fail(deny("role app scope outside boundary"))
		}
		oldRole, oldRoleExists = findRole(state, tid, roleID)
		if oldRoleExists {
			if oldRole.AppID != strings.TrimSpace(oldRole.AppID) || strings.ContainsAny(oldRole.AppID, "*?") || !slices.Contains(a.AppIDs, oldRole.AppID) {
				return fail(deny("role app scope outside boundary"))
			}
			if oldRole.AppID != c.Role.AppID {
				return fail(deny("role app_id cannot be changed"))
			}
		}
		if !slices.Contains(a.AppIDs, c.Role.AppID) {
			return fail(deny("role app scope outside boundary"))
		}
		target.AppID = c.Role.AppID
	case DeleteRole:
		role, exists := findRole(state, tid, roleID)
		if !exists {
			return fail(fmt.Errorf("%w: missing role %s", ErrInvalid, roleID))
		}
		if c.Role.AppID != "" && c.Role.AppID != role.AppID {
			return fail(deny("role app scope mismatch"))
		}
		if role.AppID != strings.TrimSpace(role.AppID) || strings.ContainsAny(role.AppID, "*?") || !slices.Contains(a.AppIDs, role.AppID) {
			return fail(deny("role app scope outside boundary"))
		}
		oldRole, oldRoleExists = role, true
		target.AppID = role.AppID
	case AssignRole, RevokeRole:
		role, exists := findRole(state, tid, roleID)
		if !exists {
			return fail(fmt.Errorf("%w: missing role %s", ErrInvalid, roleID))
		}
		if role.AppID != strings.TrimSpace(role.AppID) || strings.ContainsAny(role.AppID, "*?") || !slices.Contains(a.AppIDs, role.AppID) {
			return fail(deny("role app scope outside boundary"))
		}
		target.Kind = "role_assignment"
		target.ProjectID = c.Assignment.ProjectID
		target.AppID = role.AppID
		target.Attributes = map[string]any{"subject_type": c.Assignment.SubjectType, "subject_id": c.Assignment.SubjectID, "role_id": roleID}
	default:
		return fail(ErrInvalid)
	}
	gate, err := m.gate.AuthorizeSecurity(ctx, security, "iam:"+string(c.Operation), target)
	if err != nil {
		return fail(err)
	}
	if !gate.Allowed() || gate.RequiresEnforcement() {
		return fail(deny("management action denied or requires unsupported enforcement"))
	}
	machine, err := tenant.NewMachine(m.registry, tenant.WithClock(m.now))
	if err != nil {
		return fail(err)
	}
	next := state.Clone()
	var events []tenant.Event
	affected := []string{roleID}
	added, removed := []string{}, []string{}
	switch c.Operation {
	case PutRole:
		if !slices.Contains(a.EditableRoles, roleID) {
			return fail(deny("role not editable"))
		}
		// Parent attachments are authority-bearing references as well as permission
		// sources: both old/new parents must be explicitly within editable scope.
		old, exists := oldRole, oldRoleExists
		if !subset(c.Role.ParentIDs, a.EditableRoles) || !subset(old.ParentIDs, a.EditableRoles) {
			return fail(deny("parent role outside boundary"))
		}
		// Validate the complete replacement before diffing; no strategy downgrade.
		next, events, err = machine.PutRole(state, c.Role, actor.ID)
		if err != nil {
			return fail(err)
		}
		// Every descendant can gain/lose permissions, even with no direct assignees
		// on the edited parent. Discover over before AND after graphs.
		for changed := true; changed; {
			changed = false
			for _, snapshot := range []tenant.State{state, next} {
				for _, r := range snapshot.Roles {
					if r.TenantID != tid || slices.Contains(affected, r.ID) {
						continue
					}
					for _, p := range r.ParentIDs {
						if slices.Contains(affected, p) {
							affected = append(affected, r.ID)
							changed = true
							break
						}
					}
				}
			}
		}
		for _, id := range affected {
			if !slices.Contains(a.EditableRoles, id) {
				return fail(deny("affected descendant role outside boundary"))
			}
			if r, ok := findRole(next, tid, id); ok && (r.AppID != c.Role.AppID || !slices.Contains(a.AppIDs, r.AppID)) {
				return fail(deny("affected descendant app scope outside boundary"))
			}
			before := []string{}
			if id != roleID || exists {
				before, err = m.permissions(state, tid, id)
				if err != nil {
					return fail(err)
				}
			}
			after, e := m.permissions(next, tid, id)
			if e != nil {
				return fail(e)
			}
			added = append(added, difference(after, before)...)
			removed = append(removed, difference(before, after)...)
		}
	case DeleteRole:
		if !slices.Contains(a.DeletableRoles, roleID) {
			return fail(deny("role not deletable"))
		}
		if slices.Contains(m.protection.Roles, roleID) {
			return fail(deny("protected role affected"))
		}
		perms, e := m.permissions(state, tid, roleID)
		if e != nil {
			return fail(e)
		}
		removed = perms
		if !subset(removed, a.RevocablePermissions) {
			return fail(deny("permission delta outside grant/revoke boundary"))
		}
		next, events, err = machine.DeleteRole(state, tid, roleID, c.ForceDelete, actor.ID)
		if err != nil {
			return fail(err)
		}
	case AssignRole, RevokeRole:
		ass := c.Assignment
		if ass.SubjectID == "" || ass.SubjectType == "" || ass.SubjectID != strings.TrimSpace(ass.SubjectID) || ass.SubjectType != strings.TrimSpace(ass.SubjectType) || ass.ProjectID != strings.TrimSpace(ass.ProjectID) || !slices.Contains(a.ProjectIDs, ass.ProjectID) {
			return fail(deny("assignment scope outside boundary"))
		}
		existing := false
		for _, old := range state.Assignments {
			if equalAssignment(old, ass) {
				existing = true
				break
			}
		}
		perms, e := m.permissions(state, tid, roleID)
		if e != nil {
			return fail(e)
		}
		if c.Operation == AssignRole {
			// AssignRole does not update an existing expiry. Reject ambiguous replacement.
			if existing {
				return fail(fmt.Errorf("%w: assignment already exists; revoke explicitly first", ErrInvalid))
			}
			if !ass.ExpiresAt.IsZero() && !now.Before(ass.ExpiresAt) {
				return fail(ErrInvalid)
			}
			if !slices.Contains(a.AssignableRoles, roleID) {
				return fail(deny("role not assignable"))
			}
			added = perms
			next, events, err = machine.AssignRole(state, ass, actor.ID)
		} else {
			if !existing {
				return fail(fmt.Errorf("%w: assignment not found", ErrInvalid))
			}
			if !slices.Contains(a.RevocableRoles, roleID) {
				return fail(deny("role not revocable"))
			}
			removed = perms
			next, events, err = machine.RevokeRole(state, ass, actor.ID)
		}
		if err != nil {
			return fail(err)
		}
	default:
		return fail(ErrInvalid)
	}
	slices.Sort(added)
	added = slices.Compact(added)
	slices.Sort(removed)
	removed = slices.Compact(removed)
	slices.Sort(affected)
	// Dependency-expanded actions must be explicitly grantable/revocable. An
	// authority's own lists are never expanded to silently enlarge its ceiling.
	if !subset(added, a.GrantablePermissions) || !subset(removed, a.RevocablePermissions) {
		return fail(deny("permission delta outside grant/revoke boundary"))
	}
	for _, id := range affected {
		if slices.Contains(m.protection.Roles, id) {
			return fail(deny("protected role affected"))
		}
	}
	subjects := []Subject{}
	if c.Operation == PutRole || c.Operation == DeleteRole {
		for _, snapshot := range []tenant.State{state, next} {
			for _, ass := range snapshot.Assignments {
				if ass.TenantID == tid && slices.Contains(affected, ass.RoleID) {
					if !slices.Contains(a.ProjectIDs, ass.ProjectID) {
						return fail(deny("affected assignment scope outside boundary"))
					}
					sub := subjectOf(ass)
					if !slices.Contains(subjects, sub) {
						subjects = append(subjects, sub)
					}
				}
			}
		}
	} else {
		subjects = append(subjects, subjectOf(c.Assignment))
	}
	for _, sub := range subjects {
		if sub == actor {
			return fail(deny("self modification"))
		}
		if slices.Contains(m.protection.Subjects, sub) || !slices.Contains(a.Subjects, sub) {
			return fail(deny("affected subject outside boundary or protected"))
		}
	}
	for id, min := range m.protection.MinimumAssignees {
		users := []Subject{}
		for _, ass := range next.Assignments {
			if ass.TenantID == tid && ass.RoleID == id && ass.ProjectID == "" && !ass.Expired(now) {
				sub := subjectOf(ass)
				if !slices.Contains(users, sub) {
					users = append(users, sub)
				}
			}
		}
		if len(users) < min {
			return fail(deny("minimum administrator assignees violated"))
		}
	}
	slices.SortFunc(subjects, func(a, b Subject) int {
		if n := strings.Compare(a.Type, b.Type); n != 0 {
			return n
		}
		return strings.Compare(a.ID, b.ID)
	})
	return next, events, Impact{Roles: affected, Subjects: subjects, AddedPermissions: added, RemovedPermissions: removed}, nil
}
