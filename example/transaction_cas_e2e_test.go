package example_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"authz-sdk/credential"
	"authz-sdk/credential/refresh"
)

// A host transaction boundary, not SDK persistence. Real hosts must implement
// the same compare-and-swap + event append in ONE database transaction.
type refreshTransactionStore struct {
	mu     sync.Mutex
	state  refresh.State
	events []refresh.Event
}

func (s *refreshTransactionStore) load() refresh.State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.Clone()
}
func (s *refreshTransactionStore) commit(expected uint64, transition refresh.Transition) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Version != expected || transition.State.Version != expected+1 {
		return false
	}
	s.state = transition.State.Clone()
	s.events = append(s.events, transition.Events...)
	return true
}

func TestRefreshConcurrentCASAndAtomicEvents(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC)
	machine, err := refresh.NewMachine(refresh.Config{Keys: newRefreshDigestKeys(), MaxFamilyTTL: time.Hour, Clock: func() time.Time { return now }})
	mustNoError(t, err)
	issued, err := machine.Issue(ctx, refresh.State{}, refresh.IssueRequest{Subject: credential.SubjectRef{Type: credential.SubjectUser, ID: "alice", TenantID: "acme"}, Audience: []string{"api"}, TTL: time.Hour})
	mustNoError(t, err)
	store := &refreshTransactionStore{state: issued.State.Clone(), events: append([]refresh.Event(nil), issued.Events...)}
	snapshot := store.load()
	// Both requests compute from exactly the same version before either commits.
	candidates := make([]refresh.Transition, 2)
	for i := range candidates {
		candidates[i], err = machine.Rotate(ctx, snapshot, issued.Plaintext, "alice")
		mustNoError(t, err)
	}
	results := make(chan bool, 2)
	var wg sync.WaitGroup
	for _, candidate := range candidates {
		wg.Add(1)
		go func(candidate refresh.Transition) {
			defer wg.Done()
			results <- store.commit(snapshot.Version, candidate)
		}(candidate)
	}
	wg.Wait()
	close(results)
	winners := 0
	for committed := range results {
		if committed {
			winners++
		}
	}
	if winners != 1 || len(store.events) != len(issued.Events)+1 {
		t.Fatalf("winners=%d events=%d", winners, len(store.events))
	}
	// Do not return the losing candidate's plaintext. Reload and recompute: the
	// old token is now consumed, so persist reuse-detection revocation as well.
	current := store.load()
	reuse, err := machine.Rotate(ctx, current, issued.Plaintext, "alice")
	mustNoError(t, err)
	if reuse.Outcome != refresh.OutcomeReuseDetected || reuse.Plaintext != "" {
		t.Fatalf("reuse=%+v", reuse)
	}
	if !store.commit(current.Version, reuse) {
		t.Fatal("failed to commit reuse revocation")
	}
	final := store.load()
	if final.Families[0].Status != refresh.FamilyRevoked || final.Version != snapshot.Version+2 {
		t.Fatalf("final=%+v", final)
	}
	if store.events[len(store.events)-1].StateVersion != final.Version {
		t.Fatal("snapshot and events diverged")
	}
	// A stale retry must not change either the snapshot or event log.
	count := len(store.events)
	if store.commit(snapshot.Version, candidates[0]) || len(store.events) != count {
		t.Fatal("stale commit mutated state/events")
	}
}
