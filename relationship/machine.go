package relationship

import (
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

type State struct {
	Version uint64  `json:"version"`
	Tuples  []Tuple `json:"tuples,omitempty"`
}

func (state State) Clone() State {
	state.Tuples = append([]Tuple(nil), state.Tuples...)
	return state
}

type Machine struct{ now func() time.Time }

func NewMachine(clock func() time.Time) *Machine {
	if clock == nil {
		clock = time.Now
	}
	return &Machine{now: clock}
}

func (machine *Machine) AddTuple(state State, schema Schema, tuple Tuple, actor string) (State, []audit.Event, error) {
	if err := schema.ValidateTuple(tuple); err != nil {
		return state, []audit.Event{machine.denied("relationship.tuple_add", tuple, actor, err)}, err
	}
	if tupleIndex(state, tuple) >= 0 {
		return state, []audit.Event{machine.denied("relationship.tuple_add", tuple, actor, ErrConflict)}, ErrConflict
	}
	next := state.Clone()
	next.Version++
	next.Tuples = append(next.Tuples, tuple)
	return next, []audit.Event{machine.event("relationship.tuple_added", tuple, actor, next.Version)}, nil
}

func (machine *Machine) DeleteTuple(state State, schema Schema, tuple Tuple, actor string) (State, []audit.Event, error) {
	if err := schema.ValidateTuple(tuple); err != nil {
		return state, nil, err
	}
	i := tupleIndex(state, tuple)
	if i < 0 {
		return state, nil, ErrInvalid
	}
	next := state.Clone()
	next.Version++
	next.Tuples = append(next.Tuples[:i], next.Tuples[i+1:]...)
	return next, []audit.Event{machine.event("relationship.tuple_deleted", tuple, actor, next.Version)}, nil
}

func (machine *Machine) Snapshot(state State, schema Schema, defaultMaxDepth int) (Snapshot, error) {
	if err := schema.Validate(); err != nil {
		return Snapshot{}, err
	}
	for _, tuple := range state.Tuples {
		if err := schema.ValidateTuple(tuple); err != nil {
			return Snapshot{}, err
		}
	}
	copy := schema
	return Snapshot{Tuples: append([]Tuple(nil), state.Tuples...), DefaultMaxDepth: defaultMaxDepth, Schema: &copy}, nil
}

func (machine *Machine) event(action string, tuple Tuple, actor string, version uint64) audit.Event {
	return audit.Event{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryAuthorization, Action: action, Outcome: audit.OutcomeSuccess, TenantID: tuple.TenantID, Actor: audit.Identity{ID: actor, TenantID: tuple.TenantID}, Subject: audit.Identity{Type: tuple.Subject.Type, ID: tuple.Subject.ID, TenantID: tuple.TenantID}, Resource: audit.Resource{Type: tuple.Resource.Type, ID: tuple.Resource.ID, TenantID: tuple.TenantID}, Permission: tuple.Relation, StateVersion: version, At: machine.now()}
}

func (machine *Machine) denied(action string, tuple Tuple, actor string, err error) audit.Event {
	event := machine.event(action, tuple, actor, 0)
	event.Outcome = audit.OutcomeDenied
	event.Code = sdkerr.CodeOf(err)
	return event
}

func tupleIndex(state State, target Tuple) int {
	for i, tuple := range state.Tuples {
		if tuple == target {
			return i
		}
	}
	return -1
}
