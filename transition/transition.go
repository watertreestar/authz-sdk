// Package transition defines storage-neutral commit units and effect/proof
// bindings. It deliberately does not model database transactions or Outbox IO.
package transition

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/replay"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

const SchemaVersion uint32 = 1

var (
	ErrInvalidTransition = sdkerr.New(sdkerr.CodeTransitionInvalid, sdkerr.ClassInvalidArgument, "invalid transition")
	ErrInvalidEffect     = sdkerr.New(sdkerr.CodeEffectInvalid, sdkerr.ClassInvalidArgument, "invalid effect")
	ErrInvalidProof      = sdkerr.New(sdkerr.CodeEffectProofInvalid, sdkerr.ClassFailedPrecondition, "invalid effect proof")
)

type Metadata struct {
	SchemaVersion   uint32    `json:"schema_version"`
	OperationID     string    `json:"operation_id"`
	TenantID        string    `json:"tenant_id"`
	AggregateType   string    `json:"aggregate_type"`
	AggregateID     string    `json:"aggregate_id"`
	ExpectedVersion uint64    `json:"expected_version"`
	StateVersion    uint64    `json:"state_version"`
	CreatedAt       time.Time `json:"created_at"`
}

func (m Metadata) Validate() error {
	if m.SchemaVersion != SchemaVersion || !validID(m.OperationID) || !validID(m.TenantID) || !validID(m.AggregateType) || !validID(m.AggregateID) || m.CreatedAt.IsZero() || m.ExpectedVersion == math.MaxUint64 || m.StateVersion != m.ExpectedVersion+1 {
		return ErrInvalidTransition
	}
	return nil
}

type EffectMetadata struct {
	SchemaVersion  uint32    `json:"schema_version"`
	EffectID       string    `json:"effect_id"`
	OperationID    string    `json:"operation_id"`
	TenantID       string    `json:"tenant_id"`
	AggregateType  string    `json:"aggregate_type"`
	AggregateID    string    `json:"aggregate_id"`
	StateVersion   uint64    `json:"state_version"`
	Kind           string    `json:"kind"`
	IdempotencyKey string    `json:"idempotency_key"`
	CreatedAt      time.Time `json:"created_at"`
}

type Effect[T any] struct {
	Metadata EffectMetadata `json:"metadata"`
	Payload  T              `json:"payload"`
}

func NewEffect[T any](metadata Metadata, kind string, ordinal int, payload T) (Effect[T], error) {
	if err := metadata.Validate(); err != nil || !validID(kind) || ordinal < 0 {
		return Effect[T]{}, ErrInvalidEffect
	}
	key, err := replay.Key(metadata.OperationID, kind, fmt.Sprintf("%d", ordinal))
	if err != nil {
		return Effect[T]{}, ErrInvalidEffect
	}
	id := "effect_" + key
	return Effect[T]{Metadata: EffectMetadata{SchemaVersion: SchemaVersion, EffectID: id, OperationID: metadata.OperationID, TenantID: metadata.TenantID, AggregateType: metadata.AggregateType, AggregateID: metadata.AggregateID, StateVersion: metadata.StateVersion, Kind: kind, IdempotencyKey: id, CreatedAt: metadata.CreatedAt}, Payload: payload}, nil
}

func (m EffectMetadata) Validate(parent Metadata) error {
	if parent.Validate() != nil || m.SchemaVersion != SchemaVersion || !validID(m.EffectID) || !validID(m.Kind) || m.IdempotencyKey != m.EffectID || m.OperationID != parent.OperationID || m.TenantID != parent.TenantID || m.AggregateType != parent.AggregateType || m.AggregateID != parent.AggregateID || m.StateVersion != parent.StateVersion || !m.CreatedAt.Equal(parent.CreatedAt) {
		return ErrInvalidEffect
	}
	return nil
}

type ProofMetadata struct {
	SchemaVersion   uint32    `json:"schema_version"`
	EffectID        string    `json:"effect_id"`
	OperationID     string    `json:"operation_id"`
	TenantID        string    `json:"tenant_id"`
	AggregateType   string    `json:"aggregate_type"`
	AggregateID     string    `json:"aggregate_id"`
	PreviousVersion uint64    `json:"previous_version"`
	NewVersion      uint64    `json:"new_version"`
	ExecutionID     string    `json:"execution_id"`
	CompletedAt     time.Time `json:"completed_at"`
}

type Proof[T any] struct {
	Metadata ProofMetadata `json:"metadata"`
	Payload  T             `json:"payload"`
}

// NewProof binds a host execution result to exactly one prepared effect.
func NewProof[T any](effect EffectMetadata, executionID string, completedAt time.Time, payload T) (Proof[T], error) {
	if effect.StateVersion == 0 {
		return Proof[T]{}, ErrInvalidProof
	}
	proof := Proof[T]{Metadata: ProofMetadata{SchemaVersion: SchemaVersion, EffectID: effect.EffectID, OperationID: effect.OperationID, TenantID: effect.TenantID, AggregateType: effect.AggregateType, AggregateID: effect.AggregateID, PreviousVersion: effect.StateVersion - 1, NewVersion: effect.StateVersion, ExecutionID: executionID, CompletedAt: completedAt}, Payload: payload}
	if err := ValidateProof(effect, proof.Metadata); err != nil {
		return Proof[T]{}, err
	}
	return proof, nil
}

func ValidateProof(effect EffectMetadata, proof ProofMetadata) error {
	if proof.SchemaVersion != SchemaVersion || effect.SchemaVersion != SchemaVersion || !validID(proof.ExecutionID) || proof.CompletedAt.IsZero() || proof.CompletedAt.Before(effect.CreatedAt) || proof.EffectID != effect.EffectID || proof.OperationID != effect.OperationID || proof.TenantID != effect.TenantID || proof.AggregateType != effect.AggregateType || proof.AggregateID != effect.AggregateID || effect.StateVersion == 0 || proof.PreviousVersion != effect.StateVersion-1 || proof.NewVersion != effect.StateVersion {
		return ErrInvalidProof
	}
	return nil
}

type Transition[S, E any] struct {
	Metadata    Metadata      `json:"metadata"`
	NextState   S             `json:"next_state"`
	Effects     []Effect[E]   `json:"effects,omitempty"`
	AuditEvents []audit.Event `json:"audit_events,omitempty"`
}

// New wraps existing domain state/effect payloads without changing their
// state-machine API. kind must return a stable, non-secret effect kind.
func New[S, E any](metadata Metadata, nextState S, payloads []E, events []audit.Event, kind func(E) string) (Transition[S, E], error) {
	if metadata.Validate() != nil || len(payloads) > 0 && kind == nil {
		return Transition[S, E]{}, ErrInvalidTransition
	}
	value := Transition[S, E]{Metadata: metadata, NextState: nextState, Effects: make([]Effect[E], 0, len(payloads)), AuditEvents: audit.Clone(events)}
	for index, payload := range payloads {
		effect, err := NewEffect(metadata, kind(payload), index, payload)
		if err != nil {
			return Transition[S, E]{}, err
		}
		value.Effects = append(value.Effects, effect)
	}
	if err := value.Validate(nil, nil); err != nil {
		return Transition[S, E]{}, err
	}
	return value, nil
}

func (t Transition[S, E]) Validate(validateState func(S) error, validatePayload func(E) error) error {
	if err := t.Metadata.Validate(); err != nil {
		return err
	}
	if validateState != nil {
		if err := validateState(t.NextState); err != nil {
			return fmt.Errorf("%w: next state: %v", ErrInvalidTransition, err)
		}
	}
	seen := map[string]struct{}{}
	for _, effect := range t.Effects {
		if err := effect.Metadata.Validate(t.Metadata); err != nil {
			return err
		}
		if _, exists := seen[effect.Metadata.EffectID]; exists {
			return ErrInvalidEffect
		}
		seen[effect.Metadata.EffectID] = struct{}{}
		if validatePayload != nil {
			if err := validatePayload(effect.Payload); err != nil {
				return fmt.Errorf("%w: payload: %v", ErrInvalidEffect, err)
			}
		}
	}
	for _, event := range t.AuditEvents {
		if err := event.Validate(); err != nil || event.StateVersion != 0 && event.StateVersion != t.Metadata.StateVersion {
			return fmt.Errorf("%w: audit event", ErrInvalidTransition)
		}
	}
	return nil
}

func validID(value string) bool {
	trimmed := strings.TrimSpace(value)
	return value == trimmed && value != "" && len(value) <= 256 && !strings.ContainsAny(value, "\x00\r\n")
}
