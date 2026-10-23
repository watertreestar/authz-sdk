package keyring

import (
	"errors"
	"testing"
	"time"
)

func TestRotationRetiresActiveKey(t *testing.T) {
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	machine := NewMachine(WithClock(func() time.Time { return now }))
	first := testKey("k1", now)
	state, _, err := machine.Add(State{}, first, "admin")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = machine.Activate(state, "issuer", "k1", "admin")
	if err != nil || !state.Keys[0].CanSign(now) {
		t.Fatalf("activate = %#v, %v", state, err)
	}

	second := testKey("k2", now)
	state, events, err := machine.Rotate(state, second, "admin")
	if err != nil || state.Version != 3 || len(events) != 1 {
		t.Fatalf("rotate = %#v, %#v, %v", state, events, err)
	}
	if state.Keys[0].Status != StatusRetired || state.Keys[0].CanSign(now) || !state.Keys[0].CanVerify(now) {
		t.Fatalf("old key = %#v", state.Keys[0])
	}
	if state.Keys[1].Status != StatusActive || !state.Keys[1].CanSign(now) || events[0].PreviousKey != "k1" {
		t.Fatalf("new key/event = %#v, %#v", state.Keys[1], events[0])
	}
}

func TestInvalidKeyAndFailureAtomicity(t *testing.T) {
	now := time.Now()
	machine := NewMachine(WithClock(func() time.Time { return now }))
	if _, _, err := machine.Add(State{}, Key{ID: "k", Issuer: "i", Algorithm: AlgorithmEdDSA}, ""); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("invalid window = %v", err)
	}
	state, _, _ := machine.Add(State{}, testKey("k1", now), "")
	original := state.Clone()
	failed, events, err := machine.Retire(state, "issuer", "k1", "")
	if !errors.Is(err, ErrInvalidTransition) || events != nil || failed.Version != original.Version || failed.Keys[0].Status != original.Keys[0].Status {
		t.Fatalf("failed transition = %#v, %#v, %v", failed, events, err)
	}
}

func TestRevokeStopsVerification(t *testing.T) {
	now := time.Now()
	machine := NewMachine(WithClock(func() time.Time { return now }))
	state, _, _ := machine.Add(State{}, testKey("k1", now), "")
	state, _, _ = machine.Activate(state, "issuer", "k1", "")
	state, _, err := machine.Revoke(state, "issuer", "k1", "")
	if err != nil || state.Keys[0].CanVerify(now) {
		t.Fatalf("revoke = %#v, %v", state.Keys[0], err)
	}
}

func testKey(id string, now time.Time) Key {
	return Key{ID: id, Issuer: "issuer", Algorithm: AlgorithmEdDSA, NotBefore: now.Add(-time.Minute), SignUntil: now.Add(time.Hour), VerifyUntil: now.Add(2 * time.Hour)}
}
