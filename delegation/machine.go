// Package delegation implements pure Delegation and RunAs state transitions.
package delegation

import (
	"context"
	"maps"
	"sort"
	"strings"
	"time"

	core "authz-sdk"
	"authz-sdk/audit"
	"authz-sdk/authn"
	resourcecore "authz-sdk/resource"
	"authz-sdk/sdkerr"
)

var (
	ErrInvalid        = sdkerr.New(sdkerr.CodeDelegationInvalid, sdkerr.ClassInvalidArgument, "invalid delegation transition")
	ErrNotFound       = sdkerr.New(sdkerr.CodeDelegationNotFound, sdkerr.ClassNotFound, "delegation not found")
	ErrExpired        = sdkerr.New(sdkerr.CodeDelegationExpired, sdkerr.ClassFailedPrecondition, "delegation expired")
	ErrDenied         = sdkerr.New(sdkerr.CodeDelegationDenied, sdkerr.ClassPermissionDenied, "delegation denied")
	ErrScopeExceeded  = sdkerr.New(sdkerr.CodeDelegationScopeExceeded, sdkerr.ClassPermissionDenied, "delegation scope exceeded")
	ErrResourceDenied = sdkerr.New(sdkerr.CodeDelegationResourceDenied, sdkerr.ClassPermissionDenied, "delegation resource denied")
)

type Mode string

const (
	ModeImpersonation Mode = "impersonation"
	ModeRestricted    Mode = "restricted"
)

type Status string

const (
	StatusRequested Status = "requested"
	StatusApproved  Status = "approved"
	StatusActive    Status = "active"
	StatusRevoked   Status = "revoked"
)

type ResourceSelector struct {
	Types      []string               `json:"types,omitempty"`
	IDs        []string               `json:"ids,omitempty"`
	ProjectIDs []string               `json:"project_ids,omitempty"`
	AppIDs     []string               `json:"app_ids,omitempty"`
	Unified    *resourcecore.Selector `json:"unified,omitempty"`
}
type Approval struct {
	Required   bool      `json:"required"`
	ApprovedBy string    `json:"approved_by,omitempty"`
	ApprovedAt time.Time `json:"approved_at,omitempty"`
}
type Grant struct {
	ID                       string           `json:"id"`
	TenantID                 string           `json:"tenant_id"`
	AppID                    string           `json:"app_id,omitempty"`
	Mode                     Mode             `json:"mode"`
	Actor                    core.Subject     `json:"actor"`
	Subject                  core.Subject     `json:"subject"`
	Scopes                   []string         `json:"scopes"`
	Audiences                []string         `json:"audiences,omitempty"`
	Resources                ResourceSelector `json:"resources,omitempty"`
	StartsAt                 time.Time        `json:"starts_at"`
	ExpiresAt                time.Time        `json:"expires_at"`
	Approval                 Approval         `json:"approval"`
	ReasonRequired           bool             `json:"reason_required,omitempty"`
	RequireMFA               bool             `json:"require_mfa,omitempty"`
	MinimumAssurance         int              `json:"minimum_assurance,omitempty"`
	MaximumAuthenticationAge time.Duration    `json:"maximum_authentication_age,omitempty"`
	ActorPermission          string           `json:"actor_permission,omitempty"`
	Status                   Status           `json:"status"`
	Version                  uint64           `json:"version"`
	RevokedAt                time.Time        `json:"revoked_at,omitempty"`
}
type RunAsSession struct {
	ID                 string           `json:"id"`
	ParentSessionID    string           `json:"parent_session_id"`
	DelegationID       string           `json:"delegation_id"`
	TenantID           string           `json:"tenant_id"`
	Actor              core.Subject     `json:"actor"`
	Subject            core.Subject     `json:"subject"`
	EffectiveScopes    []string         `json:"effective_scopes"`
	EffectiveAudiences []string         `json:"effective_audiences,omitempty"`
	EffectiveResources ResourceSelector `json:"effective_resources"`
	Reason             string           `json:"reason,omitempty"`
	StartedAt          time.Time        `json:"started_at"`
	ExpiresAt          time.Time        `json:"expires_at"`
	EndedAt            time.Time        `json:"ended_at,omitempty"`
	Version            uint64           `json:"version"`
}

// ParentSessionSnapshot is loaded by the host and supplied to BeginRunAs. The
// delegation state machine never reads a Session store itself.
type ParentSessionSnapshot struct {
	ID        string
	TenantID  string
	Principal authn.Principal
	ExpiresAt time.Time
	Revoked   bool
}
type State struct {
	Version  uint64         `json:"version"`
	Grants   []Grant        `json:"grants,omitempty"`
	Sessions []RunAsSession `json:"sessions,omitempty"`
}

func cloneSubject(s core.Subject) core.Subject {
	s.Attributes = cloneStrings(s.Attributes)
	if s.Actor != nil {
		a := cloneSubject(*s.Actor)
		s.Actor = &a
	}
	return s
}
func cloneSelector(s ResourceSelector) ResourceSelector {
	s.Types = append([]string(nil), s.Types...)
	s.IDs = append([]string(nil), s.IDs...)
	s.ProjectIDs = append([]string(nil), s.ProjectIDs...)
	s.AppIDs = append([]string(nil), s.AppIDs...)
	if s.Unified != nil {
		copy := *s.Unified
		copy.TenantIDs = append([]string(nil), copy.TenantIDs...)
		copy.AppIDs = append([]string(nil), copy.AppIDs...)
		copy.Kinds = append([]string(nil), copy.Kinds...)
		copy.Namespaces = append([]string(nil), copy.Namespaces...)
		copy.ProjectIDs = append([]string(nil), copy.ProjectIDs...)
		copy.IDs = append([]string(nil), copy.IDs...)
		copy.Attributes = maps.Clone(copy.Attributes)
		copy.Predicates = append([]resourcecore.Predicate(nil), copy.Predicates...)
		for i := range copy.Predicates {
			copy.Predicates[i].StringValues = append([]string(nil), copy.Predicates[i].StringValues...)
		}
		s.Unified = &copy
	}
	return s
}
func cloneGrant(g Grant) Grant {
	g.Actor = cloneSubject(g.Actor)
	g.Subject = cloneSubject(g.Subject)
	g.Scopes = append([]string(nil), g.Scopes...)
	g.Audiences = append([]string(nil), g.Audiences...)
	g.Resources = cloneSelector(g.Resources)
	return g
}
func (s State) Clone() State {
	out := State{Version: s.Version, Grants: make([]Grant, len(s.Grants)), Sessions: make([]RunAsSession, len(s.Sessions))}
	for i, g := range s.Grants {
		out.Grants[i] = cloneGrant(g)
	}
	for i, v := range s.Sessions {
		v.Actor = cloneSubject(v.Actor)
		v.Subject = cloneSubject(v.Subject)
		v.EffectiveScopes = append([]string(nil), v.EffectiveScopes...)
		v.EffectiveAudiences = append([]string(nil), v.EffectiveAudiences...)
		v.EffectiveResources = cloneSelector(v.EffectiveResources)
		out.Sessions[i] = v
	}
	return out
}

type Machine struct {
	now         func() time.Time
	maxRunAsTTL time.Duration
}

const defaultRunAsMaxTTL = 15 * time.Minute

func NewMachine(now func() time.Time) *Machine {
	if now == nil {
		now = time.Now
	}
	return &Machine{now: now, maxRunAsTTL: defaultRunAsMaxTTL}
}

// NewMachineWithRunAsTTL overrides the platform RunAs TTL ceiling.
func NewMachineWithRunAsTTL(now func() time.Time, maxTTL time.Duration) (*Machine, error) {
	if maxTTL <= 0 {
		return nil, ErrInvalid
	}
	machine := NewMachine(now)
	machine.maxRunAsTTL = maxTTL
	return machine, nil
}
func (m *Machine) RequestGrant(state State, g Grant, requester string) (State, []audit.Event, error) {
	now := m.now()
	g.ID = strings.TrimSpace(g.ID)
	g.TenantID = strings.TrimSpace(g.TenantID)
	g.Scopes = normalize(g.Scopes)
	g.Audiences = normalize(g.Audiences)
	var selectorErr error
	g.Resources, selectorErr = normalizeSelector(g.Resources, g.TenantID)
	if selectorErr != nil {
		return state, nil, ErrInvalid
	}
	if g.ID == "" || g.TenantID == "" || g.Actor.ID == "" || g.Subject.ID == "" || g.Actor.TenantID != g.TenantID || g.Subject.TenantID != g.TenantID || g.Actor.ID == g.Subject.ID || len(g.Scopes) == 0 || g.ExpiresAt.IsZero() || !now.Before(g.ExpiresAt) || g.Mode != ModeImpersonation && g.Mode != ModeRestricted || g.MinimumAssurance < 0 || g.MaximumAuthenticationAge < 0 {
		return state, nil, ErrInvalid
	}
	if g.Mode == ModeImpersonation && (!g.Approval.Required || !g.RequireMFA || g.MinimumAssurance < 2 || g.MaximumAuthenticationAge <= 0) {
		return state, nil, ErrInvalid
	}
	for _, existing := range state.Grants {
		if existing.ID == g.ID {
			return state, nil, ErrInvalid
		}
	}
	if g.StartsAt.IsZero() {
		g.StartsAt = now
	}
	if g.StartsAt.After(g.ExpiresAt) {
		return state, nil, ErrInvalid
	}
	g.Version = 1
	if g.Approval.Required {
		g.Status = StatusRequested
	} else {
		g.Status = StatusApproved
	}
	next := state.Clone()
	next.Version++
	next.Grants = append(next.Grants, g)
	sort.Slice(next.Grants, func(i, j int) bool { return next.Grants[i].ID < next.Grants[j].ID })
	return next, []audit.Event{grantEvent("delegation.requested", g, requester, now, next.Version)}, nil
}
func (m *Machine) Approve(state State, id, approver string) (State, []audit.Event, error) {
	g, index := findGrant(state, id)
	if index < 0 {
		return state, nil, ErrNotFound
	}
	if g.Status != StatusRequested || strings.TrimSpace(approver) == "" || approver == g.Actor.ID {
		return state, nil, ErrInvalid
	}
	now := m.now()
	next := state.Clone()
	next.Version++
	next.Grants[index].Status = StatusApproved
	next.Grants[index].Approval.ApprovedBy = approver
	next.Grants[index].Approval.ApprovedAt = now
	next.Grants[index].Version++
	return next, []audit.Event{grantEvent("delegation.approved", next.Grants[index], approver, now, next.Version)}, nil
}
func (m *Machine) Activate(state State, id, actor string) (State, []audit.Event, error) {
	g, index := findGrant(state, id)
	if index < 0 {
		return state, nil, ErrNotFound
	}
	now := m.now()
	if g.Status != StatusApproved || now.Before(g.StartsAt) || !now.Before(g.ExpiresAt) {
		return state, nil, ErrInvalid
	}
	next := state.Clone()
	next.Version++
	next.Grants[index].Status = StatusActive
	next.Grants[index].Version++
	return next, []audit.Event{grantEvent("delegation.activated", next.Grants[index], actor, now, next.Version)}, nil
}
func (m *Machine) Revoke(state State, id, actor string) (State, []audit.Event, error) {
	g, index := findGrant(state, id)
	if index < 0 {
		return state, nil, ErrNotFound
	}
	if g.Status == StatusRevoked {
		return state, nil, ErrInvalid
	}
	now := m.now()
	next := state.Clone()
	next.Version++
	next.Grants[index].Status = StatusRevoked
	next.Grants[index].RevokedAt = now
	next.Grants[index].Version++
	events := []audit.Event{grantEvent("delegation.revoked", next.Grants[index], actor, now, next.Version)}
	for i, s := range next.Sessions {
		if s.DelegationID == id && s.EndedAt.IsZero() {
			next.Sessions[i].EndedAt = now
			next.Sessions[i].Version++
			events = append(events, sessionEvent("run_as.ended", next.Sessions[i], actor, now, next.Version))
		}
	}
	return next, events, nil
}

func (m *Machine) BeginRunAs(state State, session RunAsSession, requestedScopes []string, resource core.Resource, actor string, parents ...ParentSessionSnapshot) (State, []audit.Event, error) {
	now := m.now()
	fail := func(err error) (State, []audit.Event, error) {
		return state, []audit.Event{runAsFailureEvent(session, actor, now, err)}, err
	}
	if strings.TrimSpace(session.ID) == "" || strings.TrimSpace(session.ParentSessionID) == "" {
		return fail(ErrInvalid)
	}
	if len(parents) != 1 {
		return fail(ErrInvalid)
	}
	for _, s := range state.Sessions {
		if s.ID == session.ID {
			return fail(ErrInvalid)
		}
	}
	g, err := Evaluate(state, session.DelegationID, session.Actor, session.Subject, "", requestedScopes, resource, now)
	if err != nil {
		return fail(err)
	}
	if g.ReasonRequired && strings.TrimSpace(session.Reason) == "" {
		return fail(ErrDenied)
	}
	parent := parents[0]
	if parent.ID != session.ParentSessionID || parent.Revoked || parent.TenantID != g.TenantID || !now.Before(parent.ExpiresAt) ||
		parent.Principal.ID != g.Actor.ID || string(parent.Principal.Type) != string(g.Actor.Type) || parent.Principal.TenantID != g.TenantID {
		return fail(ErrDenied)
	}
	session.TenantID = g.TenantID
	session.Actor = cloneSubject(g.Actor)
	session.Subject = cloneSubject(g.Subject)
	session.EffectiveScopes = intersection(requestedScopes, g.Scopes)
	if len(requestedScopes) == 0 {
		session.EffectiveScopes = append([]string(nil), g.Scopes...)
	}
	session.EffectiveAudiences = append([]string(nil), g.Audiences...)
	session.EffectiveResources = cloneSelector(g.Resources)
	session.StartedAt = now
	session.ExpiresAt = earliest(g.ExpiresAt, parent.ExpiresAt, now.Add(m.maxRunAsTTL))
	session.Version = 1
	next := state.Clone()
	next.Version++
	next.Sessions = append(next.Sessions, session)
	sort.Slice(next.Sessions, func(i, j int) bool { return next.Sessions[i].ID < next.Sessions[j].ID })
	return next, []audit.Event{sessionEvent("run_as.started", session, actor, now, next.Version)}, nil
}

// EndRunAsByParentSession applies the cascade required after a host revokes a
// parent Session. It is pure and does not load or persist either aggregate.
func (m *Machine) EndRunAsByParentSession(state State, parentSessionID, actor string) (State, []audit.Event, error) {
	parentSessionID = strings.TrimSpace(parentSessionID)
	if parentSessionID == "" {
		return state, nil, ErrInvalid
	}
	now := m.now()
	next := state.Clone()
	events := []audit.Event{}
	for index := range next.Sessions {
		if next.Sessions[index].ParentSessionID != parentSessionID || !next.Sessions[index].EndedAt.IsZero() {
			continue
		}
		if len(events) == 0 {
			next.Version++
		}
		next.Sessions[index].EndedAt = now
		next.Sessions[index].Version++
		events = append(events, sessionEvent("run_as.ended", next.Sessions[index], actor, now, next.Version))
	}
	return next, events, nil
}
func (m *Machine) EndRunAs(state State, id, actor string) (State, []audit.Event, error) {
	index := -1
	for i, s := range state.Sessions {
		if s.ID == id {
			index = i
			break
		}
	}
	if index < 0 {
		return state, nil, ErrNotFound
	}
	if !state.Sessions[index].EndedAt.IsZero() {
		return state, nil, ErrInvalid
	}
	now := m.now()
	next := state.Clone()
	next.Version++
	next.Sessions[index].EndedAt = now
	next.Sessions[index].Version++
	return next, []audit.Event{sessionEvent("run_as.ended", next.Sessions[index], actor, now, next.Version)}, nil
}

func Evaluate(state State, id string, actor, subject core.Subject, audience string, scopes []string, resource core.Resource, now time.Time) (Grant, error) {
	g, _ := findGrant(state, id)
	if g.ID == "" {
		return Grant{}, ErrNotFound
	}
	if g.Status != StatusActive {
		return Grant{}, ErrDenied
	}
	if now.Before(g.StartsAt) || !now.Before(g.ExpiresAt) {
		return Grant{}, ErrExpired
	}
	if g.TenantID == "" || actor.TenantID != g.TenantID || subject.TenantID != g.TenantID || actor.ID != g.Actor.ID || actor.Type != g.Actor.Type || subject.ID != g.Subject.ID || subject.Type != g.Subject.Type {
		return Grant{}, ErrDenied
	}
	if audience != "" && !contains(g.Audiences, audience) {
		return Grant{}, ErrDenied
	}
	if !subset(scopes, g.Scopes) {
		return Grant{}, ErrScopeExceeded
	}
	if !resourceAllowed(g.Resources, resource) {
		return Grant{}, ErrResourceDenied
	}
	return cloneGrant(g), nil
}
func findGrant(state State, id string) (Grant, int) {
	for i, g := range state.Grants {
		if g.ID == id {
			return g, i
		}
	}
	return Grant{}, -1
}
func resourceAllowed(s ResourceSelector, r core.Resource) bool {
	if r.Type == "" && r.ID == "" && r.ProjectID == "" && r.AppID == "" {
		return true
	}
	selector, err := s.ToUnifiedSelector(r.TenantID)
	if err != nil {
		return false
	}
	attributes := make(map[string]any, len(r.Attributes))
	for key, value := range r.Attributes {
		attributes[key] = value
	}
	matched, err := selector.Match(resourcecore.Resource{Scheme: r.Scheme, TenantID: r.TenantID, AppID: r.AppID, Kind: r.Type, Namespace: r.Namespace, ProjectID: r.ProjectID, Name: r.Name, ID: r.ID, Attributes: attributes})
	return err == nil && matched
}
func allows(values []string, value string) bool {
	if len(values) == 0 {
		return true
	}
	return value != "" && contains(values, value)
}
func subset(values, allowed []string) bool {
	for _, v := range normalize(values) {
		if !contains(allowed, v) {
			return false
		}
	}
	return true
}
func intersection(values, allowed []string) []string {
	out := []string{}
	for _, v := range normalize(values) {
		if contains(allowed, v) {
			out = append(out, v)
		}
	}
	return out
}
func contains(values []string, value string) bool {
	for _, v := range values {
		if v == value || v == "*" {
			return true
		}
	}
	return false
}
func normalize(values []string) []string {
	set := map[string]bool{}
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			set[v] = true
		}
	}
	out := make([]string, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}
func normalizeSelector(s ResourceSelector, tenantID string) (ResourceSelector, error) {
	s.Types = normalize(s.Types)
	s.IDs = normalize(s.IDs)
	s.ProjectIDs = normalize(s.ProjectIDs)
	s.AppIDs = normalize(s.AppIDs)
	selector, err := s.ToUnifiedSelector(tenantID)
	if err != nil {
		return ResourceSelector{}, err
	}
	s.Unified = &selector
	return s, nil
}

// ToUnifiedSelector adapts legacy delegation fields to resource.Selector.
// Query execution and persistence remain host responsibilities.
func (s ResourceSelector) ToUnifiedSelector(tenantID string) (resourcecore.Selector, error) {
	legacy := resourcecore.Selector{TenantIDs: legacyValues([]string{tenantID}), AppIDs: legacyValues(s.AppIDs), Kinds: legacyValues(s.Types), ProjectIDs: legacyValues(s.ProjectIDs), IDs: legacyValues(s.IDs)}
	if s.Unified == nil {
		return legacy.Normalize()
	}
	return legacy.Intersect(*s.Unified)
}

func legacyValues(values []string) []string {
	values = normalize(values)
	if contains(values, "*") {
		return nil
	}
	return values
}

func earliest(values ...time.Time) time.Time {
	var result time.Time
	for _, value := range values {
		if value.IsZero() {
			continue
		}
		if result.IsZero() || value.Before(result) {
			result = value
		}
	}
	return result
}
func cloneStrings(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
func grantEvent(action string, g Grant, actor string, at time.Time, version uint64) audit.Event {
	return audit.Event{Category: audit.CategoryDelegation, Action: action, Outcome: audit.OutcomeSuccess, TenantID: g.TenantID, AppID: g.AppID, Actor: audit.Identity{ID: actor, TenantID: g.TenantID}, Subject: audit.Identity{Type: string(g.Subject.Type), ID: g.Subject.ID, TenantID: g.TenantID}, DelegationID: g.ID, StateVersion: version, At: at}
}
func sessionEvent(action string, s RunAsSession, actor string, at time.Time, version uint64) audit.Event {
	return audit.Event{Category: audit.CategoryDelegation, Action: action, Outcome: audit.OutcomeSuccess, TenantID: s.TenantID, Actor: audit.Identity{ID: actor, TenantID: s.TenantID}, Subject: audit.Identity{Type: string(s.Subject.Type), ID: s.Subject.ID, TenantID: s.TenantID}, SessionID: s.ID, DelegationID: s.DelegationID, StateVersion: version, At: at}
}

func runAsFailureEvent(s RunAsSession, actor string, at time.Time, err error) audit.Event {
	return audit.Event{Category: audit.CategoryDelegation, Action: "run_as.start", Outcome: audit.OutcomeDenied, Code: sdkerr.CodeOf(err), TenantID: s.TenantID, Actor: audit.Identity{ID: actor, TenantID: s.TenantID}, Subject: audit.Identity{Type: string(s.Subject.Type), ID: s.Subject.ID, TenantID: s.TenantID}, SessionID: s.ID, DelegationID: s.DelegationID, Reason: err.Error(), At: at}
}

type StateProvider interface {
	DelegationState(context.Context, string) (State, error)
}
type StateProviderFunc func(context.Context, string) (State, error)

func (f StateProviderFunc) DelegationState(ctx context.Context, tenantID string) (State, error) {
	return f(ctx, tenantID)
}

type Validator struct {
	provider StateProvider
	now      func() time.Time
}

func NewValidator(provider StateProvider, now func() time.Time) (*Validator, error) {
	if provider == nil {
		return nil, ErrInvalid
	}
	if now == nil {
		now = time.Now
	}
	return &Validator{provider: provider, now: now}, nil
}
func (v *Validator) ValidateDelegation(ctx context.Context, actor, subject core.Subject, audience string, scopes []string) (core.DelegationApproval, error) {
	state, err := v.provider.DelegationState(ctx, actor.TenantID)
	if err != nil {
		return core.DelegationApproval{}, err
	}
	for _, g := range state.Grants {
		if g.Actor.ID == actor.ID && g.Subject.ID == subject.ID {
			match, e := Evaluate(state, g.ID, actor, subject, audience, scopes, core.Resource{}, v.now())
			if e == nil {
				return core.DelegationApproval{ID: match.ID, Scopes: append([]string(nil), match.Scopes...), ExpiresAt: match.ExpiresAt}, nil
			}
		}
	}
	return core.DelegationApproval{}, ErrNotFound
}
func (v *Validator) ValidateDelegationAccess(ctx context.Context, id string, actor, subject core.Subject, permission string, resource core.Resource) error {
	state, err := v.provider.DelegationState(ctx, actor.TenantID)
	if err != nil {
		return err
	}
	_, err = Evaluate(state, id, actor, subject, "", []string{permission}, resource, v.now())
	return err
}

func (v *Validator) EvaluateDelegationAccess(ctx context.Context, id string, actor, subject core.Subject, permission string, resource core.Resource) (core.DelegationAccess, error) {
	state, err := v.provider.DelegationState(ctx, actor.TenantID)
	if err != nil {
		return core.DelegationAccess{}, err
	}
	grant, err := Evaluate(state, id, actor, subject, "", []string{permission}, resource, v.now())
	if err != nil {
		return core.DelegationAccess{}, err
	}
	access := core.DelegationAccess{
		Mode:                     core.DelegationMode(grant.Mode),
		ActorPermission:          grant.ActorPermission,
		MinimumAssurance:         grant.MinimumAssurance,
		MaximumAuthenticationAge: grant.MaximumAuthenticationAge,
	}
	return access, nil
}

// SecurityContext projects an active RunAs session into authentication context data.
func (s RunAsSession) SecurityContext(assurance int) authn.SecurityContext {
	context, err := s.SecurityContextAt(time.Now(), assurance)
	if err != nil {
		return authn.SecurityContext{}
	}
	return context
}

// SecurityContextAt rejects ended and expired RunAs sessions before projection.
func (s RunAsSession) SecurityContextAt(now time.Time, assurance int) (authn.SecurityContext, error) {
	if !s.EndedAt.IsZero() || s.ExpiresAt.IsZero() || !now.Before(s.ExpiresAt) {
		return authn.SecurityContext{}, ErrDenied
	}
	subject := authn.Principal{Type: authn.PrincipalType(s.Subject.Type), ID: s.Subject.ID, TenantID: s.TenantID, Attributes: map[string]any{}}
	actor := authn.Principal{Type: authn.PrincipalType(s.Actor.Type), ID: s.Actor.ID, TenantID: s.TenantID}
	subject.Actor = &actor
	return authn.SecurityContext{Principal: subject, Credential: authn.CredentialContext{Kind: authn.CredentialSession, SessionID: s.ID, DelegationID: s.DelegationID, ScopeBound: true, Scopes: append([]string(nil), s.EffectiveScopes...), AudienceBound: len(s.EffectiveAudiences) > 0, Audience: append([]string(nil), s.EffectiveAudiences...), ExpiresAt: s.ExpiresAt, Evidence: []authn.AuthenticationEvidence{{Method: authn.MethodSession, Assurance: assurance, AuthenticatedAt: s.StartedAt}}}}, nil
}
