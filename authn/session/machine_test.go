package session

import (
	"context"
	"errors"
	"testing"
	"time"

	"authz-sdk/authn"
)

func record(id string, now time.Time) Record {
	return Record{ID: id, TenantID: "t1", AppID: "pc", Kind: "browser", Principal: authn.Principal{Type: authn.PrincipalUser, ID: "u1", TenantID: "t1"}, ExpiresAt: now.Add(time.Hour)}
}
func TestSessionLifecycleAndProjection(t *testing.T) {
	now := time.Date(2026, 10, 25, 9, 0, 0, 0, time.UTC)
	machine := NewMachine(func() time.Time { return now })
	state, events, err := machine.Create(State{}, record("s1", now), "u1")
	if err != nil || len(events) != 1 || !events[0].Valid() {
		t.Fatalf("state=%#v events=%#v err=%v", state, events, err)
	}
	replacement := record("s2", now)
	state, events, err = machine.Rotate(state, "s1", replacement, "u1")
	if err != nil || len(events) != 2 {
		t.Fatal(err)
	}
	old, _ := state.Find("s1")
	if old.Status != StatusRevoked {
		t.Fatalf("old=%#v", old)
	}
	projected, err := (SnapshotStore{State: state}).GetSession(context.Background(), "s2")
	if err != nil || projected.ParentSessionID != "s1" || projected.Revoked {
		t.Fatalf("session=%#v err=%v", projected, err)
	}
	state, _, err = machine.Touch(state, "s2", now.Add(time.Minute), "u1")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = machine.RevokeSubject(state, "t1", authn.Principal{Type: authn.PrincipalUser, ID: "u1"}, "pc", "admin")
	if err != nil {
		t.Fatal(err)
	}
	current, _ := state.Find("s2")
	if current.Status != StatusRevoked {
		t.Fatalf("current=%#v", current)
	}
}
func TestApplyEffectsRevokesOldest(t *testing.T) {
	now := time.Date(2026, 10, 25, 9, 0, 0, 0, time.UTC)
	machine := NewMachine(func() time.Time { return now })
	state := State{}
	for _, id := range []string{"s1", "s2", "s3"} {
		var err error
		state, _, err = machine.Create(state, record(id, now), "u1")
		if err != nil {
			t.Fatal(err)
		}
	}
	state, events, err := machine.ApplyEffects(state, []authn.SessionEffect{{Type: authn.SessionEffectRevokeExcess, SessionID: "s3", Count: 1}}, "system")
	if err != nil || len(events) != 1 {
		t.Fatal(err)
	}
	s1, _ := state.Find("s1")
	if s1.Status != StatusRevoked {
		t.Fatalf("s1=%#v", s1)
	}
	_, _, err = machine.Revoke(state, "missing", "x")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err=%v", err)
	}
}

func TestSessionFailureBranches(t *testing.T) {
	now := time.Now()
	machine := NewMachine(nil)
	if _, _, err := machine.Create(State{}, Record{}, "x"); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	state, _, _ := machine.Create(State{}, record("s", now), "x")
	state, events, err := machine.Revoke(state, "s", "x")
	if err != nil || len(events) != 1 {
		t.Fatal(err)
	}
	if _, _, err = machine.Revoke(state, "s", "x"); !errors.Is(err, ErrRevoked) {
		t.Fatal(err)
	}
	if _, _, err = machine.ApplyEffects(state, []authn.SessionEffect{{Type: "unknown"}}, "x"); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if _, err = (SnapshotStore{State: state}).GetSession(context.Background(), "missing"); !errors.Is(err, authn.ErrSessionNotFound) {
		t.Fatal(err)
	}
}
