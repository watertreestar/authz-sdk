package credential

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestMachineLifecycleAndFailureAtomicity(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	machine := NewMachine(WithClock(func() time.Time { return now }))
	record := testRecord("c1", "secret-verifier")

	state, events, err := machine.Register(State{}, record, "admin")
	if err != nil || state.Version != 1 || len(events) != 1 {
		t.Fatalf("register = %#v, %#v, %v", state, events, err)
	}
	if state.Records[0].CreatedAt != now || state.Records[0].Version != 1 {
		t.Fatalf("record metadata = %#v", state.Records[0])
	}

	original := state.Clone()
	failed, failedEvents, err := machine.Activate(state, "c1", "admin")
	if !errors.Is(err, ErrInvalidTransition) || failedEvents != nil {
		t.Fatalf("activate active = %#v, %v", failedEvents, err)
	}
	if failed.Version != original.Version || failed.Records[0].Status != original.Records[0].Status {
		t.Fatal("failed transition changed state")
	}

	state, _, err = machine.Suspend(state, "c1", "admin")
	if err != nil || state.Records[0].Status != StatusSuspended {
		t.Fatalf("suspend = %#v, %v", state, err)
	}
	state, _, err = machine.Activate(state, "c1", "admin")
	if err != nil || state.Records[0].Status != StatusActive {
		t.Fatalf("activate = %#v, %v", state, err)
	}

	replacement := testRecord("c2", "new-verifier")
	state, events, err = machine.Rotate(state, "c1", replacement, "admin")
	if err != nil || state.Version != 4 || len(state.Records) != 2 {
		t.Fatalf("rotate = %#v, %#v, %v", state, events, err)
	}
	if state.Records[0].Status != StatusRevoked || state.Records[1].ReplacesID != "c1" {
		t.Fatalf("rotation records = %#v", state.Records)
	}
	if record.Status != "" || record.CreatedAt != (time.Time{}) {
		t.Fatal("input record was mutated")
	}
}

func TestEventsDoNotContainVerifier(t *testing.T) {
	machine := NewMachine()
	_, events, err := machine.Register(State{}, testRecord("c1", "do-not-leak"), "admin")
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "do-not-leak") || strings.Contains(string(encoded), "verifier") {
		t.Fatalf("event leaked verifier: %s", encoded)
	}
}

func TestRegisterValidation(t *testing.T) {
	machine := NewMachine()
	tests := []Record{
		{},
		{ID: "c", Kind: KindPassword, Subject: SubjectRef{Type: SubjectService, ID: "s"}, Verifier: Verifier{Scheme: "x", Value: "x"}},
		{ID: "c", Kind: KindAPIKey, Subject: SubjectRef{Type: SubjectService, ID: "s"}, Verifier: Verifier{Scheme: "x", Value: "x"}},
	}
	for _, record := range tests {
		if _, _, err := machine.Register(State{}, record, ""); !errors.Is(err, ErrInvalidRecord) {
			t.Fatalf("record %#v: %v", record, err)
		}
	}
}

func TestRevokeAndDuplicateProtection(t *testing.T) {
	now := time.Now().UTC()
	machine := NewMachine(WithClock(func() time.Time { return now }))
	state, _, err := machine.Register(State{}, testRecord("c1", "one"), "")
	if err != nil {
		t.Fatal(err)
	}
	state, events, err := machine.Revoke(state, "c1", "admin")
	if err != nil || state.Records[0].Status != StatusRevoked || events[0].Type != EventRevoked {
		t.Fatalf("revoke = %#v, %#v, %v", state, events, err)
	}
	if _, _, err := machine.Revoke(state, "c1", ""); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("second revoke = %v", err)
	}
	if _, _, err := machine.Revoke(state, "missing", ""); !errors.Is(err, ErrCredentialMissing) {
		t.Fatalf("missing revoke = %v", err)
	}
	if _, _, err := machine.Register(state, testRecord("c1", "two"), ""); !errors.Is(err, ErrCredentialExists) {
		t.Fatalf("duplicate id = %v", err)
	}
}

func TestPublicIDAndRotationValidation(t *testing.T) {
	now := time.Now().UTC()
	machine := NewMachine(WithClock(func() time.Time { return now }))
	api := Record{ID: "a1", Kind: KindAPIKey, Subject: SubjectRef{Type: SubjectService, ID: "svc"}, PublicID: "public", Verifier: Verifier{Scheme: "hmac", Value: "one"}}
	state, _, err := machine.Register(State{}, api, "")
	if err != nil {
		t.Fatal(err)
	}
	duplicate := api
	duplicate.ID = "a2"
	if _, _, err := machine.Register(state, duplicate, ""); !errors.Is(err, ErrCredentialExists) {
		t.Fatalf("duplicate public id = %v", err)
	}
	if _, _, err := machine.Rotate(state, "missing", duplicate, ""); !errors.Is(err, ErrCredentialMissing) {
		t.Fatalf("missing rotation = %v", err)
	}
	wrongSubject := duplicate
	wrongSubject.PublicID = "new-public"
	wrongSubject.Subject.ID = "other"
	if _, _, err := machine.Rotate(state, "a1", wrongSubject, ""); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("wrong subject = %v", err)
	}
	duplicate.ID = "a3"
	if _, _, err := machine.Rotate(state, "a1", duplicate, ""); !errors.Is(err, ErrCredentialExists) {
		t.Fatalf("duplicate rotation public id = %v", err)
	}
}

func testRecord(id, verifier string) Record {
	return Record{
		ID:       id,
		Kind:     KindPassword,
		Subject:  SubjectRef{Type: SubjectUser, ID: "u1", TenantID: "t1"},
		Verifier: Verifier{Scheme: "argon2id", Value: verifier},
	}
}
