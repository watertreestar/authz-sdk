package safewindow

import (
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
)

// testHost models one serializable host transaction. It is not SDK storage or
// evidence that a production database meets the atomic read/write contract.
type testHost struct {
	mu        sync.Mutex
	snapshot  Snapshot
	proof     VerificationProof
	now       time.Time
	events    []audit.Event
	failAudit bool
}

func (h *testHost) commit(tr Transition) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.snapshot.State.Binding != tr.State.Binding || h.snapshot.State.Version != tr.ExpectedStateVersion || h.snapshot.Policy.Version != tr.ExpectedPolicyVersion {
		return loginstate.ErrCommitConflict
	}
	current, err := loginstate.EvaluateLifecycle(tr.Access, h.snapshot.Login, h.now)
	if err != nil {
		return err
	}
	old := tr.Login
	if old.Binding != current.Binding || old.AccountVersion != current.AccountVersion || old.ClientPolicyVersion != current.ClientPolicyVersion || old.SessionVersion != current.SessionVersion || old.FamilyVersion != current.FamilyVersion || old.TokenVersion != current.TokenVersion {
		return loginstate.ErrCommitConflict
	}
	if h.now.Before(old.CheckedAt) || !h.now.Before(tr.NotAfter) {
		return loginstate.ErrSessionInactive
	}
	if tr.Proof != nil {
		p := h.proof
		if !h.snapshot.Policy.Enabled || p.ID != tr.Proof.ID || p.Version != tr.ExpectedProofVersion || p.Consumed || !h.now.Before(p.ExpiresAt) {
			return ErrProofReplay
		}
	}
	if h.failAudit {
		return errors.New("audit storage unavailable")
	}
	h.snapshot.State = tr.State.Clone()
	if tr.Proof != nil {
		h.proof = tr.Proof.Clone()
	}
	h.events = append(h.events, audit.Clone(tr.AuditEvents)...)
	return nil
}

func TestSafeOpenAtomicConsumptionAndSingleConcurrentWinner(t *testing.T) {
	s, a, proof, now := fixture(t)
	p1, err := OpenSafe(s, a, proof, now)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := OpenSafe(s, a, proof, now)
	if err != nil {
		t.Fatal(err)
	}
	h := &testHost{snapshot: s, proof: proof, now: now, failAudit: true}
	if err := h.commit(p1); err == nil || h.proof.Consumed || !reflect.DeepEqual(h.snapshot.State, s.State) {
		t.Fatal("partial write after audit failure", err)
	}
	h.failAudit = false
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for _, p := range []Transition{p1, p2} {
		wg.Add(1)
		go func(p Transition) { defer wg.Done(); results <- h.commit(p) }(p)
	}
	wg.Wait()
	close(results)
	winners := 0
	for err := range results {
		if err == nil {
			winners++
		} else if !errors.Is(err, loginstate.ErrCommitConflict) {
			t.Fatal(err)
		}
	}
	if winners != 1 || !h.proof.Consumed || len(h.events) != 1 || h.snapshot.State.Version != 1 {
		t.Fatal("proof was consumed more than once")
	}
	if _, err := CheckSafe(h.snapshot, a, now); err != nil {
		t.Fatal(err)
	}
}

func TestSafeOpenCannotCommitPastAuthorityOrConcurrentLogout(t *testing.T) {
	for _, edit := range []func(*testHost){
		func(h *testHost) { h.now = h.proof.ExpiresAt },
		func(h *testHost) { h.snapshot.Policy.Version++ },
		func(h *testHost) { h.snapshot.Login.Token.Access.TokenID = "another-live-token" },
		func(h *testHost) { h.snapshot.Login.Session.Revoked = true; h.snapshot.Login.Session.Version++ },
		func(h *testHost) { h.snapshot.Login.Security.AuthVersion++; h.snapshot.Login.Security.AccountVersion++ },
		func(h *testHost) { h.proof.Consumed = true; h.proof.Version++ },
	} {
		s, a, proof, now := fixture(t)
		plan, err := OpenSafe(s, a, proof, now)
		if err != nil {
			t.Fatal(err)
		}
		h := &testHost{snapshot: s, proof: proof, now: now}
		edit(h)
		if err := h.commit(plan); err == nil || len(h.snapshot.State.Windows) != 0 || len(h.events) != 0 {
			t.Fatal("stale open committed", err)
		}
	}
}

func TestSafeCloseFencesAnOlderOpenPlan(t *testing.T) {
	s, a, proof, now := fixture(t)
	opened, err := OpenSafe(s, a, proof, now)
	if err != nil {
		t.Fatal(err)
	}
	s.State = opened.State
	fresh := proof.Clone()
	fresh.ID = "fresh-proof"
	opening, err := OpenSafe(s, a, fresh, now)
	if err != nil {
		t.Fatal(err)
	}
	closing, err := CloseSafe(s, a, now)
	if err != nil {
		t.Fatal(err)
	}
	h := &testHost{snapshot: s, proof: fresh, now: now}
	if err := h.commit(closing); err != nil {
		t.Fatal(err)
	}
	if err := h.commit(opening); !errors.Is(err, loginstate.ErrCommitConflict) {
		t.Fatal(err)
	}
	if _, err := CheckSafe(h.snapshot, a, now); !errors.Is(err, ErrRequired) {
		t.Fatal("old candidate reopened closed window", err)
	}
}
