package hostintegration_test

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/transition"
)

type accountState struct {
	Version uint64
	Enabled bool
}

type notification struct{ Template string }

// testCAS illustrates a host transaction boundary. It is neither exported nor
// suitable as a persistence implementation.
type testCAS struct {
	mu    sync.Mutex
	state accountState
}

func (c *testCAS) commit(expected uint64, next accountState) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state.Version != expected {
		return errors.New("version conflict")
	}
	c.state = next
	return nil
}

func TestTransitionCASAndEffectProof(t *testing.T) {
	now := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	metadata := transition.Metadata{
		SchemaVersion: transition.SchemaVersion, OperationID: "enable-account-1", TenantID: "tenant-a",
		AggregateType: "account", AggregateID: "alice", ExpectedVersion: 7, StateVersion: 8, CreatedAt: now,
	}
	unit, err := transition.New(metadata, accountState{Version: 8, Enabled: true}, []notification{{Template: "account-enabled"}}, nil, func(notification) string { return "send_notification" })
	if err != nil {
		t.Fatal(err)
	}

	store := &testCAS{state: accountState{Version: 7}}
	if err := store.commit(unit.Metadata.ExpectedVersion, unit.NextState); err != nil {
		t.Fatal(err)
	}
	if err := store.commit(unit.Metadata.ExpectedVersion, unit.NextState); err == nil {
		t.Fatal("stale transition unexpectedly committed twice")
	}

	// A real host persists the effect/outbox atomically with the state update,
	// executes it idempotently, then records this proof.
	proof, err := transition.NewProof(unit.Effects[0].Metadata, "worker-attempt-42", now.Add(time.Second), struct{ MessageID string }{"message-9"})
	if err != nil {
		t.Fatal(err)
	}
	if err := transition.ValidateProof(unit.Effects[0].Metadata, proof.Metadata); err != nil {
		t.Fatal(err)
	}
}
