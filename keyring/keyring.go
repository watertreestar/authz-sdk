// Package keyring models signing-key metadata and lifecycle transitions.
// Private and symmetric key material is deliberately absent from State/Event.
package keyring

import (
	"context"
	"crypto"
	"fmt"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

type Algorithm string

const (
	AlgorithmEdDSA Algorithm = "EdDSA"
	AlgorithmRS256 Algorithm = "RS256"
)

type Status string

const (
	StatusStaged  Status = "staged"
	StatusActive  Status = "active"
	StatusRetired Status = "retired"
	StatusRevoked Status = "revoked"
)

type Key struct {
	ID          string    `json:"id"`
	Issuer      string    `json:"issuer"`
	Algorithm   Algorithm `json:"algorithm"`
	Status      Status    `json:"status"`
	Version     uint64    `json:"version"`
	NotBefore   time.Time `json:"not_before"`
	SignUntil   time.Time `json:"sign_until"`
	VerifyUntil time.Time `json:"verify_until"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func (k Key) CanSign(now time.Time) bool {
	return k.Status == StatusActive && withinWindow(now, k.NotBefore, k.SignUntil)
}

func (k Key) CanVerify(now time.Time) bool {
	return (k.Status == StatusActive || k.Status == StatusRetired) && withinWindow(now, k.NotBefore, k.VerifyUntil)
}

type State struct {
	Version uint64 `json:"version"`
	Keys    []Key  `json:"keys,omitempty"`
}

func (s State) Clone() State {
	out := s
	out.Keys = append([]Key(nil), s.Keys...)
	return out
}

func (s State) Find(issuer, id string) (Key, bool) {
	for _, key := range s.Keys {
		if key.Issuer == issuer && key.ID == id {
			return key, true
		}
	}
	return Key{}, false
}

type EventType string

const (
	EventAdded     EventType = "signing_key_added"
	EventActivated EventType = "signing_key_activated"
	EventRotated   EventType = "signing_key_rotated"
	EventRetired   EventType = "signing_key_retired"
	EventRevoked   EventType = "signing_key_revoked"
)

type Event struct {
	Type         EventType `json:"type"`
	Issuer       string    `json:"issuer"`
	KeyID        string    `json:"key_id"`
	PreviousKey  string    `json:"previous_key_id,omitempty"`
	Algorithm    Algorithm `json:"algorithm"`
	Actor        string    `json:"actor,omitempty"`
	At           time.Time `json:"at"`
	StateVersion uint64    `json:"state_version"`
}

type SigningKeyProvider interface {
	ActiveSigningKey(context.Context, string) (Key, crypto.Signer, error)
}

type VerificationKeyResolver interface {
	ResolveVerificationKey(context.Context, string, string, string) (Key, crypto.PublicKey, error)
}

var (
	ErrInvalidKey        = sdkerr.New(sdkerr.CodeCredentialInvalid, sdkerr.ClassInvalidArgument, "invalid signing-key metadata")
	ErrKeyExists         = sdkerr.New(sdkerr.CodeCredentialConflict, sdkerr.ClassConflict, "signing key already exists")
	ErrKeyNotFound       = sdkerr.New(sdkerr.CodeCredentialNotFound, sdkerr.ClassNotFound, "signing key not found")
	ErrInvalidTransition = sdkerr.New(sdkerr.CodeCredentialInvalid, sdkerr.ClassFailedPrecondition, "invalid signing-key transition")
)

type Machine struct{ now func() time.Time }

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

func (m *Machine) Add(state State, key Key, actor string) (State, []Event, error) {
	now := m.now()
	key, err := normalizeNewKey(key, now)
	if err != nil {
		return state, nil, err
	}
	if _, ok := state.Find(key.Issuer, key.ID); ok {
		return state, nil, ErrKeyExists
	}
	out := state.Clone()
	out.Version++
	out.Keys = append(out.Keys, key)
	return out, []Event{newEvent(EventAdded, key, "", actor, now, out.Version)}, nil
}

func (m *Machine) Activate(state State, issuer, id, actor string) (State, []Event, error) {
	index := keyIndex(state, issuer, id)
	if index < 0 {
		return state, nil, ErrKeyNotFound
	}
	if state.Keys[index].Status != StatusStaged {
		return state, nil, ErrInvalidTransition
	}
	now := m.now()
	if !withinWindow(now, state.Keys[index].NotBefore, state.Keys[index].SignUntil) {
		return state, nil, fmt.Errorf("%w: key is outside its signing window", ErrInvalidTransition)
	}
	out := state.Clone()
	previous := retireActive(out.Keys, issuer, out.Keys[index].Algorithm, id, now)
	out.Keys[index].Status = StatusActive
	out.Keys[index].UpdatedAt = now
	out.Keys[index].Version++
	out.Version++
	return out, []Event{newEvent(EventActivated, out.Keys[index], previous, actor, now, out.Version)}, nil
}

func (m *Machine) Rotate(state State, replacement Key, actor string) (State, []Event, error) {
	now := m.now()
	replacement, err := normalizeNewKey(replacement, now)
	if err != nil {
		return state, nil, err
	}
	if _, ok := state.Find(replacement.Issuer, replacement.ID); ok {
		return state, nil, ErrKeyExists
	}
	if !withinWindow(now, replacement.NotBefore, replacement.SignUntil) {
		return state, nil, fmt.Errorf("%w: replacement is outside its signing window", ErrInvalidTransition)
	}
	out := state.Clone()
	previous := retireActive(out.Keys, replacement.Issuer, replacement.Algorithm, replacement.ID, now)
	replacement.Status = StatusActive
	replacement.Version++
	replacement.UpdatedAt = now
	out.Keys = append(out.Keys, replacement)
	out.Version++
	return out, []Event{newEvent(EventRotated, replacement, previous, actor, now, out.Version)}, nil
}

func (m *Machine) Retire(state State, issuer, id, actor string) (State, []Event, error) {
	return m.transition(state, issuer, id, StatusActive, StatusRetired, EventRetired, actor)
}

func (m *Machine) Revoke(state State, issuer, id, actor string) (State, []Event, error) {
	index := keyIndex(state, issuer, id)
	if index < 0 {
		return state, nil, ErrKeyNotFound
	}
	if state.Keys[index].Status == StatusRevoked {
		return state, nil, ErrInvalidTransition
	}
	now := m.now()
	out := state.Clone()
	out.Keys[index].Status = StatusRevoked
	out.Keys[index].UpdatedAt = now
	out.Keys[index].Version++
	out.Version++
	return out, []Event{newEvent(EventRevoked, out.Keys[index], "", actor, now, out.Version)}, nil
}

func (m *Machine) transition(state State, issuer, id string, from, to Status, eventType EventType, actor string) (State, []Event, error) {
	index := keyIndex(state, issuer, id)
	if index < 0 {
		return state, nil, ErrKeyNotFound
	}
	if state.Keys[index].Status != from {
		return state, nil, ErrInvalidTransition
	}
	now := m.now()
	out := state.Clone()
	out.Keys[index].Status = to
	out.Keys[index].UpdatedAt = now
	out.Keys[index].Version++
	out.Version++
	return out, []Event{newEvent(eventType, out.Keys[index], "", actor, now, out.Version)}, nil
}

func normalizeNewKey(key Key, now time.Time) (Key, error) {
	key.ID = strings.TrimSpace(key.ID)
	key.Issuer = strings.TrimSpace(key.Issuer)
	if key.ID == "" || key.Issuer == "" {
		return Key{}, ErrInvalidKey
	}
	if key.Algorithm != AlgorithmEdDSA && key.Algorithm != AlgorithmRS256 {
		return Key{}, ErrInvalidKey
	}
	if key.NotBefore.IsZero() {
		key.NotBefore = now
	}
	if key.SignUntil.IsZero() || key.VerifyUntil.IsZero() || !key.NotBefore.Before(key.SignUntil) || !key.SignUntil.Before(key.VerifyUntil) {
		return Key{}, fmt.Errorf("%w: require not_before < sign_until < verify_until", ErrInvalidKey)
	}
	if key.Status != "" && key.Status != StatusStaged {
		return Key{}, fmt.Errorf("%w: new keys must be staged", ErrInvalidKey)
	}
	key.Status = StatusStaged
	key.Version = 1
	key.CreatedAt = now
	key.UpdatedAt = now
	return key, nil
}

func retireActive(keys []Key, issuer string, algorithm Algorithm, exceptID string, now time.Time) string {
	previous := ""
	for index := range keys {
		if keys[index].Issuer == issuer && keys[index].Algorithm == algorithm && keys[index].Status == StatusActive && keys[index].ID != exceptID {
			previous = keys[index].ID
			keys[index].Status = StatusRetired
			if now.Before(keys[index].SignUntil) {
				keys[index].SignUntil = now
			}
			keys[index].UpdatedAt = now
			keys[index].Version++
		}
	}
	return previous
}

func keyIndex(state State, issuer, id string) int {
	for index := range state.Keys {
		if state.Keys[index].Issuer == issuer && state.Keys[index].ID == id {
			return index
		}
	}
	return -1
}

func withinWindow(now, start, end time.Time) bool {
	return !now.Before(start) && now.Before(end)
}

func newEvent(eventType EventType, key Key, previous, actor string, at time.Time, version uint64) Event {
	return Event{Type: eventType, Issuer: key.Issuer, KeyID: key.ID, PreviousKey: previous, Algorithm: key.Algorithm, Actor: actor, At: at, StateVersion: version}
}
