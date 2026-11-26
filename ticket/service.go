package ticket

import (
	"context"
	"errors"
	"reflect"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/sdkerr"
	"github.com/watertreestar/authz-sdk/transition"
)

// Plan is trusted internal state. Save Next plus Events atomically, after
// Validate against a locked current record and the actual commit time.
type Plan struct {
	OperationID string
	Action      string
	Before      *Record
	Next        Record
	CreatedAt   time.Time
	NotAfter    time.Time
	Events      []audit.Event
}

func (p Plan) Digest() (string, error) { return transition.Fingerprint(p) }
func (p Plan) Validate(current *Record, now time.Time) error {
	if !ValidID(p.OperationID) || p.CreatedAt.IsZero() || now.Before(p.CreatedAt) || !now.Before(p.NotAfter) || !reflect.DeepEqual(current, p.Before) || p.Next.Validate() != nil {
		return ErrConflict
	}
	if p.Before == nil {
		if p.Action != "ticket.issued" || p.Next.Kind != SingleUse || p.Next.Version != 1 || p.Next.Status != Active || !p.Next.IssuedAt.Equal(p.CreatedAt) || !p.Next.ChangedAt.Equal(p.CreatedAt) || !now.Before(p.Next.ExpiresAt) {
			return ErrInvalid
		}
	} else {
		before := *p.Before
		if before.Validate() != nil || before.Version == ^uint64(0) {
			return ErrInvalid
		}
		want := before
		want.Version++
		want.ChangedAt = p.CreatedAt
		switch p.Action {
		case "ticket.consumed":
			if before.Status != Active || before.Kind != SingleUse || !now.Before(before.ExpiresAt) {
				return ErrConflict
			}
			want.Status = Consumed
		case "ticket.revoked":
			if before.Status == Revoked {
				return ErrConflict
			}
			want.Status = Revoked
		default:
			return ErrInvalid
		}
		if want != p.Next {
			return ErrInvalid
		}
	}
	if len(p.Events) != 1 || !p.Events[0].Valid() || p.Events[0].EventID != p.OperationID || p.Events[0].Action != p.Action {
		return ErrInvalid
	}
	return nil
}

// Store.Load must be authoritative. Commit evaluates all guards and stores
// the exact record, event/outbox and receipt in ONE transaction. Tombstones
// must not be reset/reused. Nil Load means known absence, not storage failure.
type Store interface {
	Load(context.Context, string) (*Record, error)
	Commit(context.Context, Plan) (transition.CommitReceipt, error)
}
type Service struct {
	store  Store
	maxTTL time.Duration
	now    func() time.Time
}

func NewService(store Store, maxTTL time.Duration, clock func() time.Time) (*Service, error) {
	if store == nil || maxTTL <= 0 {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	if clock == nil {
		clock = time.Now
	}
	return &Service{store, maxTTL, clock}, nil
}
func (s *Service) Issue(ctx context.Context, binding Binding, ttl time.Duration) (Issued, error) {
	if err := validContext(ctx); err != nil {
		return Issued{}, err
	}
	if ttl <= 0 || ttl > s.maxTTL {
		return Issued{}, ErrInvalid
	}
	now := s.now()
	draft, err := Prepare(binding, SingleUse, now, now.Add(ttl))
	if err != nil {
		return Issued{}, err
	}
	p, err := makePlan(nil, draft.Record(), "ticket.issued", now)
	if err != nil {
		return Issued{}, err
	}
	return draft.Publish(func(Record) error { return s.commit(ctx, p) })
}

// Check is inspection only. A single-use business action must Consume and
// atomically apply its business effect (or enqueue it) in Store.Commit.
func (s *Service) Check(ctx context.Context, raw string, expected Binding) (Record, error) {
	if err := validContext(ctx); err != nil {
		return Record{}, err
	}
	id, err := ID(raw)
	if err != nil {
		return Record{}, err
	}
	r, err := s.store.Load(ctx, id)
	if ctx.Err() != nil {
		return Record{}, ctx.Err()
	}
	if err != nil {
		return Record{}, errors.Join(ErrUnavailable, err)
	}
	if r == nil {
		return Record{}, ErrDenied
	}
	if err := Verify(*r, raw, expected, s.now()); err != nil {
		return Record{}, err
	}
	return *r, nil
}
func (s *Service) Consume(ctx context.Context, raw string, expected Binding) (Record, error) {
	r, err := s.Check(ctx, raw, expected)
	if err != nil {
		return Record{}, err
	}
	now := s.now()
	next, err := Use(r, raw, expected, now)
	if err != nil {
		return Record{}, err
	}
	p, err := makePlan(&r, next, "ticket.consumed", now)
	if err != nil {
		return Record{}, err
	}
	if err = s.commit(ctx, p); err != nil {
		return Record{}, err
	}
	return next, nil
}

// Revoke requires a trusted owner binding and host authorization of the caller.
func (s *Service) Revoke(ctx context.Context, id string, owner Binding) error {
	if err := validContext(ctx); err != nil {
		return err
	}
	if !ValidID(id) || owner.Validate() != nil {
		return ErrInvalid
	}
	r, err := s.store.Load(ctx, id)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return errors.Join(ErrUnavailable, err)
	}
	if r == nil || r.ID != id || r.Binding != owner {
		return ErrDenied
	}
	if r.Validate() != nil {
		return ErrInvalid
	}
	if r.Status == Revoked {
		return nil
	}
	now := s.now()
	next, err := Revoke(*r, now)
	if err != nil {
		return err
	}
	p, err := makePlan(r, next, "ticket.revoked", now)
	if err != nil {
		return err
	}
	return s.commit(ctx, p)
}
func makePlan(before *Record, next Record, action string, now time.Time) (Plan, error) {
	id, err := RandomID()
	if err != nil {
		return Plan{}, err
	}
	deadline := now.Add(time.Minute)
	if action != "ticket.revoked" && next.ExpiresAt.Before(deadline) {
		deadline = next.ExpiresAt
	}
	e := audit.Event{SchemaVersion: audit.SchemaVersion, EventID: id, Category: audit.CategoryCredential, Action: action, Outcome: audit.OutcomeSuccess, TenantID: next.Binding.Scope.TenantID, AppID: next.Binding.Scope.AppID, CredentialID: next.ID, StateVersion: next.Version, At: now, Details: map[string]string{"purpose": next.Binding.Purpose}}
	return Plan{OperationID: id, Action: action, Before: before, Next: next, CreatedAt: now, NotAfter: deadline, Events: []audit.Event{e}}, nil
}
func (s *Service) commit(ctx context.Context, p Plan) error {
	if ctx == nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := p.Validate(p.Before, s.now()); err != nil {
		return err
	}
	digest, err := p.Digest()
	if err != nil {
		return err
	}
	receipt, err := s.store.Commit(ctx, p)
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return receipt.Check(p.OperationID, digest, p.CreatedAt, p.NotAfter)
}

func validContext(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalid
	}
	return ctx.Err()
}
