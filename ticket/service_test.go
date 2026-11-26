package ticket

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/transition"
)

type testStore struct {
	mu               sync.Mutex
	rows             map[string]Record
	now              time.Time
	fail, badReceipt bool
	effects          int
}

func (s *testStore) Load(_ context.Context, id string) (*Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.rows[id]
	if !ok {
		return nil, nil
	}
	return &r, nil
}
func (s *testStore) Commit(_ context.Context, p Plan) (transition.CommitReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return transition.CommitReceipt{}, errors.New("commit unknown")
	}
	var before *Record
	if r, ok := s.rows[p.Next.ID]; ok {
		before = &r
	}
	if err := p.Validate(before, s.now); err != nil {
		return transition.CommitReceipt{}, err
	}
	s.rows[p.Next.ID] = p.Next
	if p.Action == "ticket.consumed" {
		s.effects++
	} // business effect in the SAME transaction
	d, err := p.Digest()
	if s.badReceipt {
		d = "wrong"
	}
	return transition.CommitReceipt{OperationID: p.OperationID, Digest: d, CommittedAt: s.now}, err
}
func ticketFixture(t *testing.T) (*Service, *testStore, Binding) {
	t.Helper()
	s := &testStore{rows: map[string]Record{}, now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	v, err := NewService(s, time.Hour, func() time.Time { return s.now })
	if err != nil {
		t.Fatal(err)
	}
	return v, s, Binding{Scope: Scope{"issuer", "tenant", "app", "client"}, SubjectID: "subject", Purpose: "download", ResourceID: "report:42"}
}
func TestTicketScopeAndSingleUseBusinessEffect(t *testing.T) {
	v, s, b := ticketFixture(t)
	c, err := v.Issue(context.Background(), b, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	mutations := []func(*Binding){func(b *Binding) { b.Scope.Issuer = "other" }, func(b *Binding) { b.Scope.TenantID = "other" }, func(b *Binding) { b.Scope.AppID = "other" }, func(b *Binding) { b.Scope.ClientID = "other" }, func(b *Binding) { b.SubjectID = "other" }, func(b *Binding) { b.Purpose = "other" }, func(b *Binding) { b.ResourceID = "other" }}
	for _, mutate := range mutations {
		other := b
		mutate(&other)
		if _, err := v.Consume(context.Background(), c.Value, other); err == nil {
			t.Fatal("binding widened")
		}
	}
	r, _ := s.Load(context.Background(), c.ID)
	bts, _ := json.Marshal(r)
	if strings.Contains(string(bts), c.Value) {
		t.Fatal("persisted secret")
	}
	for range 2 {
		if _, err := v.Check(context.Background(), c.Value, b); err != nil {
			t.Fatal(err)
		}
	}
	var winners atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := v.Consume(context.Background(), c.Value, b); err == nil {
				winners.Add(1)
			}
		})
	}
	wg.Wait()
	if winners.Load() != 1 || s.effects != 1 {
		t.Fatalf("winners=%d effects=%d", winners.Load(), s.effects)
	}
}
func TestTicketExpiryRevocationAndNoPublicationOnCommitFailure(t *testing.T) {
	for _, mode := range []string{"expired", "revoked", "failure", "receipt"} {
		t.Run(mode, func(t *testing.T) {
			v, s, b := ticketFixture(t)
			if mode == "failure" {
				s.fail = true
			}
			if mode == "receipt" {
				s.badReceipt = true
			}
			c, err := v.Issue(context.Background(), b, time.Minute)
			if mode == "failure" || mode == "receipt" {
				if err == nil || c.Value != "" {
					t.Fatal("secret released", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if mode == "expired" {
				s.now = c.ExpiresAt
			} else if err = v.Revoke(context.Background(), c.ID, b); err != nil {
				t.Fatal(err)
			}
			if _, err = v.Consume(context.Background(), c.Value, b); err == nil {
				t.Fatal("inactive ticket accepted")
			}
		})
	}
}
func TestDraftNeverRetriesAnAmbiguousCommit(t *testing.T) {
	_, s, b := ticketFixture(t)
	d, _ := Prepare(b, SingleUse, s.now, s.now.Add(time.Minute))
	_, err := d.Publish(func(Record) error { return errors.New("unknown") })
	if err == nil {
		t.Fatal("missing failure")
	}
	c, err := d.Publish(func(Record) error { t.Fatal("retry callback called"); return nil })
	if err == nil || c.Value != "" {
		t.Fatal("retried unknown issuance")
	}
}
func TestTicketMalformedAndCancelled(t *testing.T) {
	v, _, b := ticketFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := v.Issue(ctx, b, time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := v.Check(nil, "bad", b); err == nil {
		t.Fatal("nil context")
	}
	for _, raw := range []string{"", "bt1.a.b", "bt1..", "bt1.a.b.c"} {
		if _, err := ID(raw); err == nil {
			t.Fatal(raw)
		}
	}
}

func TestRevokingTwiceDoesNotAdvanceVersion(t *testing.T) {
	v, s, b := ticketFixture(t)
	c, err := v.Issue(context.Background(), b, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = v.Revoke(context.Background(), c.ID, b); err != nil {
			t.Fatal(err)
		}
	}
	r, _ := s.Load(context.Background(), c.ID)
	if r.Version != 2 {
		t.Fatal(r.Version)
	}
}
