// Package events dispatches committed audit/outbox events to host callbacks
// with durable, leased, at-least-once delivery. It starts no background workers
// and performs no network delivery itself.
package events

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/sdkerr"
	"github.com/watertreestar/authz-sdk/ticket"
	"github.com/watertreestar/authz-sdk/transition"
)

var (
	ErrInvalid        = sdkerr.New("event.invalid", sdkerr.ClassInvalidArgument, "invalid event subscription or delivery")
	ErrConflict       = sdkerr.New("event.conflict", sdkerr.ClassConflict, "event delivery state changed")
	ErrPayloadChanged = sdkerr.New("event.payload_changed", sdkerr.ClassConflict, "event ID reused with a different payload")
	ErrBusy           = sdkerr.New("event.busy", sdkerr.ClassConflict, "event delivery is leased or awaiting retry")
	ErrUnavailable    = sdkerr.New("event.unavailable", sdkerr.ClassUnavailable, "event source or delivery store unavailable")
	ErrHandlerFailed  = sdkerr.New("event.handler_failed", sdkerr.ClassUnavailable, "event handler failed")
)

// Empty dimensions match all values. Populated dimensions use exact OR
// matching within that dimension and AND between dimensions; no glob syntax.
// Filters are trusted application configuration, not a user authorization gate.
type Filter struct {
	Categories        []audit.Category
	Actions           []string
	Outcomes          []audit.Outcome
	TenantIDs, AppIDs []string
}

func (f Filter) Clone() Filter {
	f.Categories = slices.Clone(f.Categories)
	f.Actions = slices.Clone(f.Actions)
	f.Outcomes = slices.Clone(f.Outcomes)
	f.TenantIDs = slices.Clone(f.TenantIDs)
	f.AppIDs = slices.Clone(f.AppIDs)
	return f
}
func (f Filter) Validate() error {
	now := time.Unix(1, 0)
	for _, c := range f.Categories {
		if (audit.Event{SchemaVersion: audit.SchemaVersion, Category: c, Action: "check", Outcome: audit.OutcomeSuccess, At: now}).Validate() != nil {
			return ErrInvalid
		}
	}
	for _, o := range f.Outcomes {
		if (audit.Event{SchemaVersion: audit.SchemaVersion, Category: audit.CategorySession, Action: "check", Outcome: o, At: now}).Validate() != nil {
			return ErrInvalid
		}
	}
	for _, list := range [][]string{f.Actions, f.TenantIDs, f.AppIDs} {
		for _, s := range list {
			if !ticket.ValidID(s) || strings.Contains(s, "*") {
				return ErrInvalid
			}
		}
	}
	return nil
}
func (f Filter) Matches(e audit.Event) bool {
	return (len(f.Categories) == 0 || slices.Contains(f.Categories, e.Category)) && (len(f.Actions) == 0 || slices.Contains(f.Actions, e.Action)) && (len(f.Outcomes) == 0 || slices.Contains(f.Outcomes, e.Outcome)) && (len(f.TenantIDs) == 0 || slices.Contains(f.TenantIDs, e.TenantID)) && (len(f.AppIDs) == 0 || slices.Contains(f.AppIDs, e.AppID))
}

type Key struct{ SubscriberID, EventID string }

func (k Key) Validate() error {
	if !ticket.ValidID(k.SubscriberID) || !ticket.ValidID(k.EventID) {
		return ErrInvalid
	}
	return nil
}

// IdempotencyKey is stable across retries, leases and process restarts. An
// external effect needs its own durable deduplication using this exact key.
func (k Key) IdempotencyKey() string { d, _ := transition.Fingerprint(k); return "event1." + d }

type Delivery struct {
	Key            Key
	IdempotencyKey string
	Attempt        uint64
	Event          audit.Event
}
type Handler interface {
	Handle(context.Context, Delivery) error
}
type HandlerFunc func(context.Context, Delivery) error

func (f HandlerFunc) Handle(ctx context.Context, d Delivery) error { return f(ctx, d) }

type Subscription struct {
	ID      string
	Filter  Filter
	Handler Handler
}

type Status string

const (
	Leased    Status = "leased"
	Retry     Status = "retry"
	Delivered Status = "delivered"
)

// Record persists no callback error text or credential. Digest binds the exact
// event payload. Tombstones/receipts must survive as long as source replays can.
type Record struct {
	Key                                  Key
	Digest                               string
	Version, Attempt                     uint64
	Status                               Status
	LeaseID                              string
	LeaseUntil, NextAttemptAt, UpdatedAt time.Time
}

func (r Record) Validate() error {
	if r.Key.Validate() != nil || len(r.Digest) != 64 || r.Version == 0 || r.Attempt == 0 || r.UpdatedAt.IsZero() {
		return ErrInvalid
	}
	switch r.Status {
	case Leased:
		if !ticket.ValidID(r.LeaseID) || !r.LeaseUntil.After(r.UpdatedAt) || !r.NextAttemptAt.IsZero() {
			return ErrInvalid
		}
	case Retry:
		if r.LeaseID != "" || !r.LeaseUntil.IsZero() || !r.NextAttemptAt.After(r.UpdatedAt) {
			return ErrInvalid
		}
	case Delivered:
		if r.LeaseID != "" || !r.LeaseUntil.IsZero() || !r.NextAttemptAt.IsZero() {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

// Source MUST read immutable committed events by globally unique EventID from
// the transactional outbox. Never adapt an uncommitted plan's AuditEvents here.
type Source interface {
	LoadCommitted(context.Context, string) (audit.Event, error)
}
type SourceFunc func(context.Context, string) (audit.Event, error)

func (f SourceFunc) LoadCommitted(ctx context.Context, id string) (audit.Event, error) {
	return f(ctx, id)
}

type Result struct {
	SubscriberID string
	Status       Status
	Attempt      uint64
	Err          error
}
