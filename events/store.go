package events

import (
	"context"
	"reflect"
	"time"

	"github.com/watertreestar/authz-sdk/ticket"
	"github.com/watertreestar/authz-sdk/transition"
)

// Store persists receipt state with atomic compare-and-swap. Commit must call
// Plan.Validate with locked current state and actual time, including absence
// guards. It must not accept a stale worker's completion after lease takeover.
type Store interface {
	Load(context.Context, Key) (*Record, error)
	Commit(context.Context, Plan) (transition.CommitReceipt, error)
}
type Plan struct {
	OperationID, Action string
	Before              *Record
	After               Record
	CreatedAt, NotAfter time.Time
}

func (p Plan) Digest() (string, error) { return transition.Fingerprint(p) }
func (p Plan) Validate(current *Record, now time.Time) error {
	if !ticket.ValidID(p.OperationID) || p.CreatedAt.IsZero() || now.Before(p.CreatedAt) || !now.Before(p.NotAfter) || !reflect.DeepEqual(current, p.Before) || p.After.Validate() != nil || !p.After.UpdatedAt.Equal(p.CreatedAt) {
		return ErrConflict
	}
	want := Record{Key: p.After.Key, Digest: p.After.Digest}
	if current != nil {
		if current.Validate() != nil || current.Version == ^uint64(0) || current.Key != p.After.Key {
			return ErrInvalid
		}
		if current.Digest != p.After.Digest {
			return ErrPayloadChanged
		}
		want = *current
	}
	want.Version++
	want.UpdatedAt = p.CreatedAt
	switch p.Action {
	case "claim":
		if current != nil && (current.Status == Delivered || current.Attempt == ^uint64(0) || current.Status == Leased && p.CreatedAt.Before(current.LeaseUntil) || current.Status == Retry && p.CreatedAt.Before(current.NextAttemptAt)) {
			return ErrBusy
		}
		if !now.Before(p.After.LeaseUntil) || p.NotAfter.After(p.After.LeaseUntil) || (current != nil && current.LeaseID == p.After.LeaseID) {
			return ErrInvalid
		}
		want.Attempt++
		want.Status = Leased
		want.LeaseID = p.After.LeaseID
		want.LeaseUntil = p.After.LeaseUntil
		want.NextAttemptAt = time.Time{}
	case "complete", "retry":
		if current == nil || current.Status != Leased || !now.Before(current.LeaseUntil) || p.NotAfter.After(current.LeaseUntil) {
			return ErrConflict
		}
		want.LeaseID = ""
		want.LeaseUntil = time.Time{}
		want.Status = Delivered
		if p.Action == "retry" {
			want.Status = Retry
			want.NextAttemptAt = p.After.NextAttemptAt
		}
	default:
		return ErrInvalid
	}
	if want != p.After {
		return ErrInvalid
	}
	return nil
}
