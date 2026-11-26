package credential

import (
	"fmt"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

var (
	ErrInvalidRecord     = sdkerr.New(sdkerr.CodeCredentialInvalid, sdkerr.ClassInvalidArgument, "invalid credential record")
	ErrCredentialExists  = sdkerr.New(sdkerr.CodeCredentialConflict, sdkerr.ClassConflict, "credential already exists")
	ErrCredentialMissing = sdkerr.New(sdkerr.CodeCredentialNotFound, sdkerr.ClassNotFound, "credential not found")
	ErrInvalidTransition = sdkerr.New(sdkerr.CodeCredentialInvalid, sdkerr.ClassFailedPrecondition, "invalid credential transition")
)

type Machine struct {
	now func() time.Time
}

type Option func(*Machine)

func WithClock(now func() time.Time) Option {
	return func(machine *Machine) {
		if now != nil {
			machine.now = now
		}
	}
}

func NewMachine(options ...Option) *Machine {
	machine := &Machine{now: time.Now}
	for _, option := range options {
		if option != nil {
			option(machine)
		}
	}
	return machine
}

func (m *Machine) Register(state State, record Record, actor string) (State, []Event, error) {
	now := m.now()
	record, err := normalizeNewRecord(record, now)
	if err != nil {
		return state, nil, err
	}
	if _, ok := state.Find(record.ID); ok {
		return state, nil, ErrCredentialExists
	}
	if record.PublicID != "" {
		for _, existing := range state.Records {
			if existing.Kind == record.Kind && existing.PublicID == record.PublicID {
				return state, nil, ErrCredentialExists
			}
		}
	}
	out := state.Clone()
	out.Version++
	out.Records = append(out.Records, record)
	event := eventFor(EventRegistered, record, "", actor, now, out.Version)
	return out, []Event{event}, nil
}

func (m *Machine) Rotate(state State, currentID string, replacement Record, actor string) (State, []Event, error) {
	index := recordIndex(state, currentID)
	if index < 0 {
		return state, nil, ErrCredentialMissing
	}
	current := state.Records[index]
	if current.Status == StatusRevoked {
		return state, nil, fmt.Errorf("%w: revoked credential", ErrInvalidTransition)
	}
	if replacement.ID == current.ID {
		return state, nil, fmt.Errorf("%w: replacement id must differ", ErrInvalidRecord)
	}
	if _, ok := state.Find(replacement.ID); ok {
		return state, nil, ErrCredentialExists
	}
	if replacement.Kind != current.Kind || replacement.Subject != current.Subject {
		return state, nil, fmt.Errorf("%w: replacement kind and subject must match", ErrInvalidRecord)
	}
	if replacement.PublicID != "" {
		for _, existing := range state.Records {
			if existing.Kind == replacement.Kind && existing.PublicID == replacement.PublicID {
				return state, nil, ErrCredentialExists
			}
		}
	}
	now := m.now()
	replacement.ReplacesID = current.ID
	replacement, err := normalizeNewRecord(replacement, now)
	if err != nil {
		return state, nil, err
	}
	out := state.Clone()
	out.Version++
	out.Records[index].Status = StatusRevoked
	out.Records[index].UpdatedAt = now
	out.Records[index].Version++
	out.Records = append(out.Records, replacement)
	event := eventFor(EventRotated, current, replacement.ID, actor, now, out.Version)
	return out, []Event{event}, nil
}

func (m *Machine) Suspend(state State, id, actor string) (State, []Event, error) {
	return m.transition(state, id, StatusActive, StatusSuspended, EventSuspended, actor)
}

func (m *Machine) Activate(state State, id, actor string) (State, []Event, error) {
	return m.transition(state, id, StatusSuspended, StatusActive, EventActivated, actor)
}

func (m *Machine) Revoke(state State, id, actor string) (State, []Event, error) {
	index := recordIndex(state, id)
	if index < 0 {
		return state, nil, ErrCredentialMissing
	}
	if state.Records[index].Status == StatusRevoked {
		return state, nil, fmt.Errorf("%w: already revoked", ErrInvalidTransition)
	}
	return m.transitionAt(state, index, StatusRevoked, EventRevoked, actor)
}

func (m *Machine) transition(state State, id string, from, to Status, eventType EventType, actor string) (State, []Event, error) {
	index := recordIndex(state, id)
	if index < 0 {
		return state, nil, ErrCredentialMissing
	}
	if state.Records[index].Status != from {
		return state, nil, fmt.Errorf("%w: cannot move from %s to %s", ErrInvalidTransition, state.Records[index].Status, to)
	}
	return m.transitionAt(state, index, to, eventType, actor)
}

func (m *Machine) transitionAt(state State, index int, to Status, eventType EventType, actor string) (State, []Event, error) {
	now := m.now()
	out := state.Clone()
	out.Version++
	out.Records[index].Status = to
	out.Records[index].UpdatedAt = now
	out.Records[index].Version++
	event := eventFor(eventType, out.Records[index], "", actor, now, out.Version)
	return out, []Event{event}, nil
}

func normalizeNewRecord(record Record, now time.Time) (Record, error) {
	record.ID = strings.TrimSpace(record.ID)
	record.Subject.ID = strings.TrimSpace(record.Subject.ID)
	record.Subject.TenantID = strings.TrimSpace(record.Subject.TenantID)
	record.PublicID = strings.TrimSpace(record.PublicID)
	record.Verifier.Scheme = strings.TrimSpace(record.Verifier.Scheme)
	record.Verifier.KeyID = strings.TrimSpace(record.Verifier.KeyID)
	var valid bool
	record.Scopes, valid = uniqueNonEmptyStrings(record.Scopes)
	if !valid {
		return Record{}, fmt.Errorf("%w: invalid credential scope", ErrInvalidRecord)
	}
	record.Audience, valid = uniqueNonEmptyStrings(record.Audience)
	if !valid {
		return Record{}, fmt.Errorf("%w: invalid credential audience", ErrInvalidRecord)
	}
	if record.ID == "" || record.Subject.ID == "" || record.Verifier.Scheme == "" || record.Verifier.Value == "" {
		return Record{}, ErrInvalidRecord
	}
	if record.Subject.Type != SubjectUser && record.Subject.Type != SubjectService {
		return Record{}, fmt.Errorf("%w: unsupported subject type", ErrInvalidRecord)
	}
	switch record.Kind {
	case KindPassword:
		if record.Subject.Type != SubjectUser {
			return Record{}, fmt.Errorf("%w: passwords require a user subject", ErrInvalidRecord)
		}
	case KindAPIKey, KindClientSecret:
		if record.PublicID == "" {
			return Record{}, fmt.Errorf("%w: public id is required", ErrInvalidRecord)
		}
	default:
		return Record{}, fmt.Errorf("%w: unsupported kind", ErrInvalidRecord)
	}
	if !record.ExpiresAt.IsZero() && !now.Before(record.ExpiresAt) {
		return Record{}, fmt.Errorf("%w: expiry must be in the future", ErrInvalidRecord)
	}
	if record.Status == "" {
		record.Status = StatusActive
	}
	if record.Status != StatusActive {
		return Record{}, fmt.Errorf("%w: new records must be active", ErrInvalidRecord)
	}
	record.Version = 1
	record.CreatedAt = now
	record.UpdatedAt = now
	return record, nil
}

func uniqueNonEmptyStrings(values []string) ([]string, bool) {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			return nil, false
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result, true
}

func recordIndex(state State, id string) int {
	for index := range state.Records {
		if state.Records[index].ID == id {
			return index
		}
	}
	return -1
}

func eventFor(eventType EventType, record Record, replacementID, actor string, at time.Time, stateVersion uint64) Event {
	return Event{
		Type:          eventType,
		CredentialID:  record.ID,
		ReplacementID: replacementID,
		Kind:          record.Kind,
		Subject:       record.Subject,
		Actor:         actor,
		At:            at,
		StateVersion:  stateVersion,
	}
}
