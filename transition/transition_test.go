package transition

import (
	"errors"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
)

func metadata() Metadata {
	return Metadata{SchemaVersion: SchemaVersion, OperationID: "op", TenantID: "tenant", AggregateType: "account", AggregateID: "alice", ExpectedVersion: 4, StateVersion: 5, CreatedAt: time.Now()}
}

func TestTransitionEffectAndProofBinding(t *testing.T) {
	m := metadata()
	effect, err := NewEffect(m, "send_notice", 0, "payload")
	if err != nil {
		t.Fatal(err)
	}
	event := audit.Event{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryIdentity, Action: "changed", Outcome: audit.OutcomeSuccess, StateVersion: 5, At: m.CreatedAt}
	value := Transition[string, string]{Metadata: m, NextState: "next", Effects: []Effect[string]{effect}, AuditEvents: []audit.Event{event}}
	if err := value.Validate(func(s string) error { return nil }, nil); err != nil {
		t.Fatal(err)
	}
	proof, err := NewProof(effect.Metadata, "execution", time.Now(), "receipt")
	if err != nil {
		t.Fatal(err)
	}
	proof.Metadata.NewVersion++
	if err := ValidateProof(effect.Metadata, proof.Metadata); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("err=%v", err)
	}
}

func TestNewWrapsExistingDomainPayloads(t *testing.T) {
	m := metadata()
	event := audit.Event{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryIdentity, Action: "changed", Outcome: audit.OutcomeSuccess, StateVersion: 5, At: m.CreatedAt}
	value, err := New(m, "next", []string{"email", "sms"}, []audit.Event{event}, func(payload string) string { return "notify_" + payload })
	if err != nil || len(value.Effects) != 2 || value.Effects[0].Metadata.EffectID == value.Effects[1].Metadata.EffectID {
		t.Fatalf("value=%#v err=%v", value, err)
	}
}

func TestTransitionRejectsVersionAndDuplicateEffects(t *testing.T) {
	m := metadata()
	m.StateVersion = 7
	if err := m.Validate(); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("err=%v", err)
	}
	m = metadata()
	effect, _ := NewEffect(m, "work", 0, struct{}{})
	value := Transition[struct{}, struct{}]{Metadata: m, Effects: []Effect[struct{}]{effect, effect}}
	if err := value.Validate(nil, nil); !errors.Is(err, ErrInvalidEffect) {
		t.Fatalf("err=%v", err)
	}
}
