package events

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/transition"
)

type testStore struct {
	mu               sync.Mutex
	records          map[Key]Record
	now              time.Time
	fail, badReceipt bool
}

func (s *testStore) Load(_ context.Context, k Key) (*Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.records[k]
	if !ok {
		return nil, nil
	}
	return &r, nil
}
func (s *testStore) Commit(_ context.Context, p Plan) (transition.CommitReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return transition.CommitReceipt{}, ErrUnavailable
	}
	var current *Record
	if r, ok := s.records[p.After.Key]; ok {
		current = &r
	}
	if err := p.Validate(current, s.now); err != nil {
		return transition.CommitReceipt{}, err
	}
	s.records[p.After.Key] = p.After
	d, err := p.Digest()
	if s.badReceipt {
		d = "wrong"
	}
	return transition.CommitReceipt{OperationID: p.OperationID, Digest: d, CommittedAt: s.now}, err
}
func setup(t *testing.T, subs ...Subscription) (*Dispatcher, *testStore, *audit.Event) {
	t.Helper()
	s := &testStore{records: map[Key]Record{}, now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	e := &audit.Event{SchemaVersion: audit.SchemaVersion, EventID: "event-1", Category: audit.CategorySession, Action: "login.logout", Outcome: audit.OutcomeSuccess, TenantID: "tenant", AppID: "app", At: s.now, Details: map[string]string{"source": "committed"}}
	d, err := New(Config{Source: SourceFunc(func(_ context.Context, id string) (audit.Event, error) {
		if id != e.EventID {
			return audit.Event{}, ErrUnavailable
		}
		return e.Clone(), nil
	}), Store: s, Subscriptions: subs, Lease: time.Minute, RetryDelay: 10 * time.Second, Clock: func() time.Time { return s.now }})
	if err != nil {
		t.Fatal(err)
	}
	return d, s, e
}
func TestSubscriptionFiltersCopiesAndDurableDuplicates(t *testing.T) {
	var calls int
	var key string
	d, s, e := setup(t,
		Subscription{ID: "audit", Filter: Filter{Categories: []audit.Category{audit.CategorySession}, Actions: []string{"login.logout"}, TenantIDs: []string{"tenant"}}, Handler: HandlerFunc(func(_ context.Context, v Delivery) error {
			calls++
			key = v.IdempotencyKey
			v.Event.Details["source"] = "mutated"
			return nil
		})},
		Subscription{ID: "other-tenant", Filter: Filter{TenantIDs: []string{"other"}}, Handler: HandlerFunc(func(context.Context, Delivery) error { t.Fatal("wrong tenant"); return nil })},
		Subscription{ID: "independent", Handler: HandlerFunc(func(_ context.Context, v Delivery) error {
			if v.Event.Details["source"] != "committed" {
				t.Fatal("shared event mutation")
			}
			return nil
		})})
	for range 2 {
		results, err := d.Dispatch(context.Background(), e.EventID)
		if err != nil || len(results) != 2 || results[0].Status != Delivered {
			t.Fatal(results, err)
		}
	}
	if calls != 1 || key != (Key{"audit", e.EventID}).IdempotencyKey() || len(s.records) != 2 {
		t.Fatal("duplicate delivery", calls)
	}
	e.Reason = "changed"
	if _, err := d.Dispatch(context.Background(), e.EventID); !errors.Is(err, ErrPayloadChanged) {
		t.Fatal("changed payload accepted", err)
	}
}
func TestRetryPreservesIdempotencyKeyAndOtherSubscribers(t *testing.T) {
	var calls, other int
	var firstKey string
	d, s, e := setup(t, Subscription{ID: "retry", Handler: HandlerFunc(func(_ context.Context, v Delivery) error {
		calls++
		if calls == 1 {
			firstKey = v.IdempotencyKey
			return errors.New("temporary")
		}
		if firstKey != v.IdempotencyKey || v.Attempt != 2 {
			t.Fatal("unstable retry")
		}
		return nil
	})}, Subscription{ID: "ok", Handler: HandlerFunc(func(context.Context, Delivery) error { other++; return nil })})
	r, err := d.Dispatch(context.Background(), e.EventID)
	if !errors.Is(err, ErrHandlerFailed) || r[0].Status != Retry || r[1].Status != Delivered {
		t.Fatal(r, err)
	}
	if _, err = d.Dispatch(context.Background(), e.EventID); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	s.now = s.now.Add(10 * time.Second)
	if _, err = d.Dispatch(context.Background(), e.EventID); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || other != 1 {
		t.Fatal(calls, other)
	}
}
func TestConcurrentDispatchClaimsOneLease(t *testing.T) {
	var count atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	d, _, e := setup(t, Subscription{ID: "worker", Handler: HandlerFunc(func(context.Context, Delivery) error {
		if count.Add(1) == 1 {
			close(started)
		}
		<-release
		return nil
	})})
	finished := make(chan error, 1)
	go func() { _, err := d.Dispatch(context.Background(), e.EventID); finished <- err }()
	<-started
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := d.Dispatch(context.Background(), e.EventID); err == nil {
				t.Error("active lease stolen")
			}
		})
	}
	wg.Wait()
	close(release)
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if count.Load() != 1 {
		t.Fatal(count.Load())
	}
}
func TestExpiredWorkerCannotAcknowledgeAfterTakeover(t *testing.T) {
	var d *Dispatcher
	var s *testStore
	var e *audit.Event
	var calls int
	h := HandlerFunc(func(ctx context.Context, v Delivery) error {
		calls++
		if v.Attempt == 1 {
			s.now = s.now.Add(time.Minute)
			if _, err := d.Dispatch(ctx, e.EventID); err != nil {
				t.Fatal(err)
			}
		}
		return nil
	})
	d, s, e = setup(t, Subscription{ID: "worker", Handler: h})
	if _, err := d.Dispatch(context.Background(), e.EventID); err == nil {
		t.Fatal("stale worker acknowledged")
	}
	r, _ := s.Load(context.Background(), Key{"worker", e.EventID})
	if calls != 2 || r.Status != Delivered || r.Attempt != 2 {
		t.Fatal(calls, r)
	}
}
func TestNoCallbackBeforeCommittedClaimAndPanicRetry(t *testing.T) {
	for _, bad := range []bool{false, true} {
		d, s, e := setup(t, Subscription{ID: "worker", Handler: HandlerFunc(func(context.Context, Delivery) error { t.Fatal("unconfirmed claim called handler"); return nil })})
		s.fail = !bad
		s.badReceipt = bad
		if _, err := d.Dispatch(context.Background(), e.EventID); err == nil {
			t.Fatal("unconfirmed claim")
		}
	}
	d, _, e := setup(t, Subscription{ID: "panic", Handler: HandlerFunc(func(context.Context, Delivery) error { panic("sensitive failure") })})
	r, err := d.Dispatch(context.Background(), e.EventID)
	if !errors.Is(err, ErrHandlerFailed) || r[0].Status != Retry {
		t.Fatal(r, err)
	}
	if _, err = d.Dispatch(context.Background(), "uncommitted-id"); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
}
