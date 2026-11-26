package events

import (
	"context"
	"errors"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/sdkerr"
	"github.com/watertreestar/authz-sdk/ticket"
	"github.com/watertreestar/authz-sdk/transition"
)

type Config struct {
	Source            Source
	Store             Store
	Subscriptions     []Subscription
	Lease, RetryDelay time.Duration
	Clock             func() time.Time
}
type Dispatcher struct {
	source        Source
	store         Store
	subscriptions []Subscription
	lease, retry  time.Duration
	now           func() time.Time
}

func New(c Config) (*Dispatcher, error) {
	if c.Source == nil || c.Store == nil || len(c.Subscriptions) == 0 || c.Lease <= 0 || c.Lease > time.Hour || c.RetryDelay <= 0 {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	if c.Clock == nil {
		c.Clock = time.Now
	}
	d := &Dispatcher{source: c.Source, store: c.Store, lease: c.Lease, retry: c.RetryDelay, now: c.Clock}
	seen := map[string]bool{}
	for _, s := range c.Subscriptions {
		if !ticket.ValidID(s.ID) || s.Handler == nil || s.Filter.Validate() != nil || seen[s.ID] {
			return nil, ErrInvalid
		}
		if f, ok := s.Handler.(HandlerFunc); ok && f == nil {
			return nil, ErrInvalid
		}
		seen[s.ID] = true
		s.Filter = s.Filter.Clone()
		d.subscriptions = append(d.subscriptions, s)
	}
	return d, nil
}

// Dispatch accepts an ID, not caller-supplied event data. Independent matching
// subscribers continue after another fails. The host worker retries returned
// failures / due leases; there is no automatic goroutine or exactly-once claim.
func (d *Dispatcher) Dispatch(ctx context.Context, eventID string) ([]Result, error) {
	if ctx == nil || !ticket.ValidID(eventID) {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	e, err := d.source.LoadCommitted(ctx, eventID)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, errors.Join(ErrUnavailable, err)
	}
	if e.Validate() != nil || e.EventID != eventID {
		return nil, ErrInvalid
	}
	e = e.Clone()
	digest, err := transition.Fingerprint(e)
	if err != nil {
		return nil, err
	}
	var results []Result
	var failures []error
	for _, s := range d.subscriptions {
		if !s.Filter.Matches(e) {
			continue
		}
		result := d.deliver(ctx, s, e, digest)
		results = append(results, result)
		if result.Err != nil {
			failures = append(failures, result.Err)
		}
	}
	return results, errors.Join(failures...)
}
func (d *Dispatcher) deliver(ctx context.Context, s Subscription, e audit.Event, digest string) Result {
	result := Result{SubscriberID: s.ID}
	if err := ctx.Err(); err != nil {
		result.Err = err
		return result
	}
	key := Key{s.ID, e.EventID}
	before, err := d.store.Load(ctx, key)
	if ctx.Err() != nil {
		result.Err = ctx.Err()
		return result
	}
	if err != nil {
		result.Err = errors.Join(ErrUnavailable, err)
		return result
	}
	now := d.now()
	next := Record{Key: key, Digest: digest}
	if before != nil {
		if before.Validate() != nil || before.Key != key {
			result.Err = ErrInvalid
			return result
		}
		copy := *before
		before = &copy
		result.Status = before.Status
		result.Attempt = before.Attempt
		if before.Digest != digest {
			result.Err = ErrPayloadChanged
			return result
		}
		if before.Status == Delivered {
			return result
		}
		if before.Status == Leased && now.Before(before.LeaseUntil) || before.Status == Retry && now.Before(before.NextAttemptAt) {
			result.Err = ErrBusy
			return result
		}
		if before.Version == ^uint64(0) || before.Attempt == ^uint64(0) {
			result.Err = ErrInvalid
			return result
		}
		next = *before
	}
	leaseID, err := ticket.RandomID()
	if err != nil {
		result.Err = err
		return result
	}
	next.Version++
	next.Attempt++
	next.Status = Leased
	next.LeaseID = leaseID
	next.LeaseUntil = now.Add(d.lease)
	next.NextAttemptAt = time.Time{}
	next.UpdatedAt = now
	if err = d.commit(ctx, "claim", before, next, now, next.LeaseUntil); err != nil {
		result.Err = err
		return result
	}
	result.Status = Leased
	result.Attempt = next.Attempt
	remaining := next.LeaseUntil.Sub(d.now())
	if remaining <= 0 {
		result.Err = ErrConflict
		return result
	}
	handlerCtx, cancel := context.WithTimeout(ctx, remaining)
	handlerErr := invoke(handlerCtx, s.Handler, Delivery{Key: key, IdempotencyKey: key.IdempotencyKey(), Attempt: next.Attempt, Event: e.Clone()})
	if handlerErr == nil {
		handlerErr = handlerCtx.Err()
	}
	cancel()
	now = d.now()
	after := next
	after.Version++
	after.Status = Delivered
	after.LeaseID = ""
	after.LeaseUntil = time.Time{}
	after.UpdatedAt = now
	action := "complete"
	if handlerErr != nil {
		action = "retry"
		after.Status = Retry
		after.NextAttemptAt = now.Add(d.retry)
	}
	if err = d.commit(ctx, action, &next, after, now, next.LeaseUntil); err != nil {
		result.Err = errors.Join(err, handlerErr)
		return result
	}
	result.Status = after.Status
	if handlerErr != nil {
		result.Err = errors.Join(ErrHandlerFailed, handlerErr)
	}
	return result
}
func invoke(ctx context.Context, h Handler, d Delivery) (err error) {
	defer func() {
		if recover() != nil {
			err = ErrHandlerFailed
		}
	}()
	return h.Handle(ctx, d)
}
func (d *Dispatcher) commit(ctx context.Context, action string, before *Record, after Record, now, deadline time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	id, err := ticket.RandomID()
	if err != nil {
		return err
	}
	p := Plan{OperationID: id, Action: action, Before: before, After: after, CreatedAt: now, NotAfter: deadline}
	// Check the local fence too; the store MUST independently recheck under lock.
	if err = p.Validate(before, now); err != nil {
		return err
	}
	digest, err := p.Digest()
	if err != nil {
		return err
	}
	r, err := d.store.Commit(ctx, p)
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return r.Check(id, digest, now, deadline)
}
