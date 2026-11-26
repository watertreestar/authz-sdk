package embedded

import (
	"context"
	"reflect"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/ticket"
	"github.com/watertreestar/authz-sdk/transition"
)

type Query struct {
	Scope    ticket.Scope
	LaunchID string
	GrantID  string
}

// Load returns a consistent authoritative snapshot. Grant queries also load
// its parent Launch and current Application. Issuer/AppID always scope the
// lookup; absent TenantID/ClientID are routing hints only, never authorization.
// Commit must lock/recheck the whole Before snapshot, persist the new records
// and audit/outbox atomically, and return the exact receipt after commit.
// Inserts must separately assert the generated ID is absent. Launch queries
// return Launch only, even after exchange; Grant queries return BOTH records.
// Known absent credentials return ErrCredential; infrastructure failures must
// remain errors. A missing application must never become a permissive default.
type Store interface {
	Load(context.Context, Query) (Snapshot, error)
	Commit(context.Context, Plan) (transition.CommitReceipt, error)
}
type Plan struct {
	OperationID string
	Action      string
	Before      Snapshot
	After       Snapshot
	CreatedAt   time.Time
	NotAfter    time.Time
	Events      []audit.Event
}

func (p Plan) Digest() (string, error) { return transition.Fingerprint(p) }
func (p Plan) Validate(current Snapshot, now time.Time) error {
	if !ticket.ValidID(p.OperationID) || now.Before(p.CreatedAt) || p.CreatedAt.IsZero() || !now.Before(p.NotAfter) || !reflect.DeepEqual(current, p.Before) || !reflect.DeepEqual(p.Before.Application, p.After.Application) {
		return ErrConflict
	}
	a := current.Application
	if p.Action != "embed.revoked" && a.eligible(now) != nil {
		return ErrDenied
	}
	switch p.Action {
	case "embed.issued":
		if current.Launch != nil || current.Grant != nil || p.After.Launch == nil || p.After.Grant != nil {
			return ErrConflict
		}
		c := p.After.Launch.Code
		if validateLaunch(*p.After.Launch, a) != nil || c.Status != ticket.Active || c.Version != 1 || !c.IssuedAt.Equal(p.CreatedAt) || c.ExpiresAt.After(p.CreatedAt.Add(a.CodeTTL)) || c.ExpiresAt.After(a.ExpiresAt) {
			return ErrInvalid
		}
	case "embed.exchanged":
		if current.Launch == nil || current.Grant != nil || p.After.Launch == nil || p.After.Grant == nil || current.Launch.Code.Status != ticket.Active || !now.Before(current.Launch.Code.ExpiresAt) {
			return ErrConflict
		}
		want := current.Launch.Clone()
		want.Code.Status = ticket.Consumed
		want.Code.Version++
		want.Code.ChangedAt = p.CreatedAt
		if current.Launch.Code.Version == ^uint64(0) || !reflect.DeepEqual(want, *p.After.Launch) || validateGrant(*p.After.Grant, *p.After.Launch, a) != nil || p.After.Grant.Credential.Status != ticket.Active || p.After.Grant.Credential.Version != 1 || !p.After.Grant.Credential.IssuedAt.Equal(p.CreatedAt) || p.After.Grant.Credential.ExpiresAt.After(a.ExpiresAt) {
			return ErrInvalid
		}
	case "embed.revoked":
		if current.Launch == nil || p.After.Launch == nil {
			return ErrConflict
		}
		want := current.Clone()
		if current.Grant != nil {
			r, err := ticket.Revoke(current.Grant.Credential, p.CreatedAt)
			if err != nil {
				return err
			}
			want.Grant.Credential = r
		} else {
			r, err := ticket.Revoke(current.Launch.Code, p.CreatedAt)
			if err != nil {
				return err
			}
			want.Launch.Code = r
		}
		if !reflect.DeepEqual(want, p.After) {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	if len(p.Events) != 1 || p.Events[0].EventID != p.OperationID || p.Events[0].Action != p.Action || !p.Events[0].Valid() {
		return ErrInvalid
	}
	return nil
}
func makePlan(before, after Snapshot, action string, now, deadline time.Time) (Plan, error) {
	id, err := ticket.RandomID()
	if err != nil {
		return Plan{}, err
	}
	a := before.Application
	e := audit.Event{SchemaVersion: audit.SchemaVersion, EventID: id, Category: audit.CategoryApplication, Action: action, Outcome: audit.OutcomeSuccess, TenantID: a.Scope.TenantID, AppID: a.Scope.AppID, At: now, Actor: audit.Identity{Type: "service", ID: a.Scope.ClientID, TenantID: a.Scope.TenantID}}
	if after.Grant != nil {
		e.CredentialID = after.Grant.Credential.ID
		e.StateVersion = after.Grant.Credential.Version
	} else if after.Launch != nil {
		e.CredentialID = after.Launch.Code.ID
		e.StateVersion = after.Launch.Code.Version
	}
	return Plan{OperationID: id, Action: action, Before: before.Clone(), After: after.Clone(), CreatedAt: now, NotAfter: deadline, Events: []audit.Event{e}}, nil
}
