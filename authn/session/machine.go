// Package session implements a persistence-neutral session lifecycle state machine.
package session

import (
	"context"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

var (
	ErrInvalid  = sdkerr.New(sdkerr.CodeSessionInvalid, sdkerr.ClassInvalidArgument, "invalid session transition")
	ErrNotFound = sdkerr.New(sdkerr.CodeSessionNotFound, sdkerr.ClassNotFound, "session not found")
	ErrConflict = sdkerr.New(sdkerr.CodeSessionConflict, sdkerr.ClassConflict, "session conflict")
	ErrRevoked  = sdkerr.New(sdkerr.CodeSessionRevoked, sdkerr.ClassFailedPrecondition, "session revoked")
)

type Status string

const (
	StatusActive  Status = "active"
	StatusRevoked Status = "revoked"
)

// Record contains metadata only. Session IDs are supplied by the host; token/cookie plaintext is never stored.
type Record struct {
	ID                   string                         `json:"id"`
	ParentSessionID      string                         `json:"parent_session_id,omitempty"`
	DelegationID         string                         `json:"delegation_id,omitempty"`
	Principal            authn.Principal                `json:"principal"`
	TenantID             string                         `json:"tenant_id"`
	AppID                string                         `json:"app_id,omitempty"`
	Kind                 string                         `json:"kind,omitempty"`
	CreatedAt            time.Time                      `json:"created_at"`
	LastSeenAt           time.Time                      `json:"last_seen_at"`
	AuthenticatedAt      time.Time                      `json:"authenticated_at"`
	ExpiresAt            time.Time                      `json:"expires_at"`
	AuthVersion          int64                          `json:"auth_version,omitempty"`
	Status               Status                         `json:"status"`
	Version              uint64                         `json:"version"`
	RevokedAt            time.Time                      `json:"revoked_at,omitempty"`
	ScopeUnrestricted    bool                           `json:"scope_unrestricted,omitempty"`
	Scopes               []string                       `json:"scopes,omitempty"`
	AudienceUnrestricted bool                           `json:"audience_unrestricted,omitempty"`
	Audience             []string                       `json:"audience,omitempty"`
	Evidence             []authn.AuthenticationEvidence `json:"evidence"`
}

func (r Record) clone() Record {
	r.Principal = r.Principal.Clone()
	r.Evidence = append([]authn.AuthenticationEvidence(nil), r.Evidence...)
	r.Scopes = append([]string(nil), r.Scopes...)
	r.Audience = append([]string(nil), r.Audience...)
	return r
}

type State struct {
	Version uint64   `json:"version"`
	Records []Record `json:"records,omitempty"`
}

func (s State) Clone() State {
	out := State{Version: s.Version, Records: make([]Record, len(s.Records))}
	for i := range s.Records {
		out.Records[i] = s.Records[i].clone()
	}
	return out
}
func (s State) Find(id string) (Record, bool) {
	for _, r := range s.Records {
		if r.ID == id {
			return r.clone(), true
		}
	}
	return Record{}, false
}

type Machine struct{ now func() time.Time }

func NewMachine(now func() time.Time) *Machine {
	if now == nil {
		now = time.Now
	}
	return &Machine{now: now}
}

func (m *Machine) Create(state State, record Record, actor string) (State, []audit.Event, error) {
	now := m.now()
	record.ID = strings.TrimSpace(record.ID)
	record.TenantID = strings.TrimSpace(record.TenantID)
	if record.ID == "" || record.TenantID == "" || record.Principal.ID == "" || record.Principal.TenantID != record.TenantID || record.ExpiresAt.IsZero() || !now.Before(record.ExpiresAt) {
		return state, nil, ErrInvalid
	}
	if _, ok := state.Find(record.ID); ok {
		return state, nil, ErrConflict
	}
	if record.ParentSessionID != "" {
		parent, ok := state.Find(record.ParentSessionID)
		if !ok || parent.Status != StatusActive || parent.TenantID != record.TenantID {
			return state, nil, ErrInvalid
		}
	}
	record.Status = StatusActive
	record.Version = 1
	record.CreatedAt = now
	if record.LastSeenAt.IsZero() {
		record.LastSeenAt = now
	}
	if record.AuthenticatedAt.IsZero() {
		record.AuthenticatedAt = now
	}
	next := state.Clone()
	next.Version++
	next.Records = append(next.Records, record)
	sort.Slice(next.Records, func(i, j int) bool { return next.Records[i].ID < next.Records[j].ID })
	return next, []audit.Event{event("session.created", record, actor, now, next.Version)}, nil
}

func (m *Machine) Rotate(state State, currentID string, replacement Record, actor string) (State, []audit.Event, error) {
	current, index := find(state, currentID)
	if index < 0 {
		return state, nil, ErrNotFound
	}
	if current.Status != StatusActive {
		return state, nil, ErrRevoked
	}
	replacement.ID = strings.TrimSpace(replacement.ID)
	if replacement.ID == "" || replacement.ID == current.ID {
		return state, nil, ErrInvalid
	}
	if _, exists := state.Find(replacement.ID); exists {
		return state, nil, ErrConflict
	}
	if replacement.ParentSessionID == "" {
		replacement.ParentSessionID = current.ID
	}
	if replacement.ParentSessionID != current.ID {
		return state, nil, ErrInvalid
	}
	if replacement.TenantID != "" && replacement.TenantID != current.TenantID {
		return state, nil, ErrInvalid
	}
	if replacement.AppID != "" && replacement.AppID != current.AppID {
		return state, nil, ErrInvalid
	}
	if replacement.Kind != "" && replacement.Kind != current.Kind {
		return state, nil, ErrInvalid
	}
	if replacement.Principal.ID != "" && !reflect.DeepEqual(replacement.Principal, current.Principal) {
		return state, nil, ErrInvalid
	}
	if replacement.DelegationID != "" && replacement.DelegationID != current.DelegationID {
		return state, nil, ErrInvalid
	}
	now := m.now()
	if replacement.ExpiresAt.IsZero() || !now.Before(replacement.ExpiresAt) || replacement.ExpiresAt.After(current.ExpiresAt) {
		return state, nil, ErrInvalid
	}

	// Rotation changes only the opaque session identifier and timestamps. All
	// security boundaries are inherited from the current session.
	replacement.TenantID = current.TenantID
	replacement.AppID = current.AppID
	replacement.Kind = current.Kind
	replacement.Principal = current.Principal.Clone()
	replacement.DelegationID = current.DelegationID
	replacement.AuthVersion = current.AuthVersion
	replacement.Evidence = append([]authn.AuthenticationEvidence(nil), current.Evidence...)
	replacement.ScopeUnrestricted = current.ScopeUnrestricted
	replacement.Scopes = append([]string(nil), current.Scopes...)
	replacement.AudienceUnrestricted = current.AudienceUnrestricted
	replacement.Audience = append([]string(nil), current.Audience...)
	replacement.Status = StatusActive
	replacement.Version = 1
	replacement.CreatedAt = now
	if replacement.LastSeenAt.IsZero() {
		replacement.LastSeenAt = now
	}
	if replacement.AuthenticatedAt.IsZero() {
		replacement.AuthenticatedAt = current.AuthenticatedAt
	}

	next := state.Clone()
	next.Version++
	next.Records[index].Status = StatusRevoked
	next.Records[index].RevokedAt = now
	next.Records[index].Version++
	revoked := next.Records[index].clone()
	next.Records = append(next.Records, replacement)
	sort.Slice(next.Records, func(i, j int) bool { return next.Records[i].ID < next.Records[j].ID })
	events := []audit.Event{
		event("session.rotated", revoked, actor, now, next.Version),
		event("session.created", replacement, actor, now, next.Version),
	}
	return next, events, nil
}

func (m *Machine) Touch(state State, id string, at time.Time, actor string) (State, []audit.Event, error) {
	_, index := find(state, id)
	if index < 0 {
		return state, nil, ErrNotFound
	}
	if state.Records[index].Status != StatusActive {
		return state, nil, ErrRevoked
	}
	if at.IsZero() {
		at = m.now()
	}
	if at.Before(state.Records[index].LastSeenAt) {
		return state, nil, ErrInvalid
	}
	next := state.Clone()
	next.Version++
	next.Records[index].LastSeenAt = at
	next.Records[index].Version++
	return next, []audit.Event{event("session.touched", next.Records[index], actor, at, next.Version)}, nil
}
func (m *Machine) Revoke(state State, id, actor string) (State, []audit.Event, error) {
	_, index := find(state, id)
	if index < 0 {
		return state, nil, ErrNotFound
	}
	if state.Records[index].Status != StatusActive {
		return state, nil, ErrRevoked
	}
	return m.revokeIndexes(state, []int{index}, actor, "session.revoked")
}
func (m *Machine) RevokeSubject(state State, tenantID string, principal authn.Principal, appID, actor string) (State, []audit.Event, error) {
	indexes := []int{}
	for i, r := range state.Records {
		if r.Status == StatusActive && r.TenantID == tenantID && r.Principal.Type == principal.Type && r.Principal.ID == principal.ID && (appID == "" || r.AppID == appID) {
			indexes = append(indexes, i)
		}
	}
	if len(indexes) == 0 {
		return state, nil, ErrNotFound
	}
	return m.revokeIndexes(state, indexes, actor, "session.subject_revoked")
}
func (m *Machine) ApplyEffects(state State, effects []authn.SessionEffect, actor string) (State, []audit.Event, error) {
	next := state
	events := []audit.Event{}
	for _, effect := range effects {
		var ev []audit.Event
		var err error
		switch effect.Type {
		case authn.SessionEffectTouch:
			next, ev, err = m.Touch(next, effect.SessionID, effect.At, actor)
		case authn.SessionEffectRevokeExcess:
			next, ev, err = m.revokeOldest(next, effect.SessionID, effect.Count, actor)
		default:
			return state, nil, ErrInvalid
		}
		if err != nil {
			return state, nil, err
		}
		events = append(events, ev...)
	}
	return next, events, nil
}
func (m *Machine) revokeOldest(state State, exclude string, count int, actor string) (State, []audit.Event, error) {
	if count <= 0 {
		return state, nil, ErrInvalid
	}
	base, index := find(state, exclude)
	if index < 0 {
		return state, nil, ErrNotFound
	}
	indexes := []int{}
	for i, r := range state.Records {
		if r.Status == StatusActive && r.ID != exclude && r.TenantID == base.TenantID && r.AppID == base.AppID && r.Kind == base.Kind && r.Principal.SameIdentity(base.Principal) {
			indexes = append(indexes, i)
		}
	}
	sort.Slice(indexes, func(i, j int) bool {
		a, b := state.Records[indexes[i]], state.Records[indexes[j]]
		if a.LastSeenAt.Equal(b.LastSeenAt) {
			return a.CreatedAt.Before(b.CreatedAt)
		}
		return a.LastSeenAt.Before(b.LastSeenAt)
	})
	if count > len(indexes) {
		count = len(indexes)
	}
	return m.revokeIndexes(state, indexes[:count], actor, "session.excess_revoked")
}
func (m *Machine) revokeIndexes(state State, indexes []int, actor, action string) (State, []audit.Event, error) {
	now := m.now()
	next := state.Clone()
	next.Version++
	events := make([]audit.Event, 0, len(indexes))
	for _, i := range indexes {
		next.Records[i].Status = StatusRevoked
		next.Records[i].RevokedAt = now
		next.Records[i].Version++
		events = append(events, event(action, next.Records[i], actor, now, next.Version))
	}
	return next, events, nil
}
func find(state State, id string) (Record, int) {
	for i, r := range state.Records {
		if r.ID == id {
			return r, i
		}
	}
	return Record{}, -1
}
func event(action string, r Record, actor string, at time.Time, version uint64) audit.Event {
	return audit.Event{SchemaVersion: audit.SchemaVersion, Category: audit.CategorySession, Action: action, Outcome: audit.OutcomeSuccess, TenantID: r.TenantID, AppID: r.AppID, Actor: audit.Identity{ID: actor, TenantID: r.TenantID}, Subject: audit.Identity{Type: string(r.Principal.Type), ID: r.Principal.ID, TenantID: r.TenantID}, SessionID: r.ID, DelegationID: r.DelegationID, StateVersion: version, At: at}
}

// SnapshotStore adapts an already-loaded state to authn.SessionStore without I/O.
type SnapshotStore struct{ State State }

func (s SnapshotStore) GetSession(_ context.Context, id string) (authn.Session, error) {
	r, ok := s.State.Find(id)
	if !ok {
		return authn.Session{}, authn.ErrSessionNotFound
	}
	return authn.Session{ID: r.ID, ParentSessionID: r.ParentSessionID, DelegationID: r.DelegationID, Principal: r.Principal.Clone(), Evidence: append([]authn.AuthenticationEvidence(nil), r.Evidence...), TenantID: r.TenantID, AppID: r.AppID, Kind: r.Kind, CreatedAt: r.CreatedAt, LastSeenAt: r.LastSeenAt, AuthenticatedAt: r.AuthenticatedAt, ExpiresAt: r.ExpiresAt, AuthVersion: r.AuthVersion, Revoked: r.Status != StatusActive, ScopeUnrestricted: r.ScopeUnrestricted, Scopes: append([]string(nil), r.Scopes...), AudienceUnrestricted: r.AudienceUnrestricted, Audience: append([]string(nil), r.Audience...)}, nil
}
