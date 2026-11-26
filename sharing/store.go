package sharing

import (
	"context"
	"reflect"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/ticket"
	"github.com/watertreestar/authz-sdk/transition"
)

type Action string

const (
	Publish  Action = "publish"
	Revise   Action = "revise"
	Pause    Action = "pause"
	Resume   Action = "resume"
	Revoke   Action = "revoke"
	Rotate   Action = "rotate"
	Exchange Action = "exchange"
)

// Command is the EXACT proposal presented to the host publisher authorizer.
// Approval is internal and is never accepted from the browser.
type Command struct {
	Action        Action
	Scope         Scope
	PublicationID string
	Before        *Publication
	Specification *Specification
}

func (c Command) Digest() (string, error) { return transition.Fingerprint(c) }
func (c Command) Clone() Command {
	if c.Before != nil {
		p := c.Before.Clone()
		c.Before = &p
	}
	if c.Specification != nil {
		s := c.Specification.Clone()
		c.Specification = &s
	}
	return c
}

type Approval struct {
	ID, ActorID, CommandDigest string
	Version                    uint64
	Enabled, Consumed          bool
	ExpiresAt                  time.Time
}

// Authorize must authenticate/authorize the supplied verified security context,
// check ownership and requested resources/operations, and durably create a
// short-lived single-use Approval. It may integrate a human approval workflow.
// Enabled in Store.Load MUST reflect current publisher and policy eligibility.
type Authorizer interface {
	AuthorizeSharing(context.Context, authn.SecurityContext, Command) (Approval, error)
}
type AuthorizerFunc func(context.Context, authn.SecurityContext, Command) (Approval, error)

func (f AuthorizerFunc) AuthorizeSharing(ctx context.Context, s authn.SecurityContext, c Command) (Approval, error) {
	return f(ctx, s, c)
}

type Query struct {
	Scope                                   Scope
	PublicationID, CredentialID, ApprovalID string
}
type Snapshot struct {
	Publication *Publication
	Grant       *Grant
	Approval    *Approval
}

func (s Snapshot) Clone() Snapshot {
	if s.Publication != nil {
		p := s.Publication.Clone()
		s.Publication = &p
	}
	if s.Grant != nil {
		g := s.Grant.Clone()
		s.Grant = &g
	}
	if s.Approval != nil {
		a := *s.Approval
		s.Approval = &a
	}
	return s
}

// Store.Load uses one authoritative read point. Credential queries return the
// current publication and, for short credentials, its grant. Issuer/AppID scope
// all lookups. Missing publications are nil, missing credentials ErrCredential.
// Commit locks all Before facts/current publisher eligibility, calls Validate
// with actual commit time, consumes approval, writes publication/grant/events
// and receipt atomically. Assert ALL newly generated IDs absent, including link
// IDs. Keep old IDs unusable after rotation; never resurrect revoked records.
type Store interface {
	Load(context.Context, Query) (Snapshot, error)
	Commit(context.Context, Plan) (transition.CommitReceipt, error)
}
type Plan struct {
	OperationID         string
	Command             Command
	Before, After       Snapshot
	CreatedAt, NotAfter time.Time
	Events              []audit.Event
}

func (p Plan) Digest() (string, error) { return transition.Fingerprint(p) }
func (p Plan) Validate(current Snapshot, now time.Time) error {
	if !ticket.ValidID(p.OperationID) || p.CreatedAt.IsZero() || now.Before(p.CreatedAt) || !now.Before(p.NotAfter) || !reflect.DeepEqual(current, p.Before) || p.After.Publication == nil || p.After.Publication.Validate() != nil {
		return ErrConflict
	}
	c := p.Command
	after := p.After.Publication
	if c.Scope.Validate() != nil || c.Scope != after.Scope || c.PublicationID != after.ID || !reflect.DeepEqual(c.Before, current.Publication) {
		return ErrInvalid
	}
	if c.Action == Exchange {
		if current.Approval != nil || p.After.Approval != nil || current.Publication == nil || !current.Publication.live(now) || !reflect.DeepEqual(current.Publication, p.After.Publication) || current.Grant != nil || p.After.Grant == nil || c.Specification != nil {
			return ErrConflict
		}
		g := p.After.Grant
		if g.validate(*after) != nil || g.Credential.Status != ticket.Active || g.Credential.Version != 1 || !g.Credential.IssuedAt.Equal(p.CreatedAt) || !now.Before(g.Credential.ExpiresAt) {
			return ErrInvalid
		}
	} else {
		digest, err := c.Digest()
		a := current.Approval
		if err != nil || a == nil || !ticket.ValidID(a.ID) || !ticket.ValidID(a.ActorID) || a.Version == 0 || a.Version == ^uint64(0) || !a.Enabled || a.Consumed || a.CommandDigest != digest || !now.Before(a.ExpiresAt) || p.NotAfter.After(a.ExpiresAt) || current.Grant != nil || p.After.Grant != nil {
			return ErrDenied
		}
		consumed := *a
		consumed.Consumed = true
		consumed.Version++
		if !reflect.DeepEqual(p.After.Approval, &consumed) {
			return ErrInvalid
		}
		if c.Action == Publish {
			if current.Publication != nil || c.Specification == nil || !reflect.DeepEqual(*c.Specification, after.Specification) || after.Version != 1 || after.Status != Active || !after.CreatedAt.Equal(p.CreatedAt) || !after.UpdatedAt.Equal(p.CreatedAt) || !after.live(now) {
				return ErrInvalid
			}
		} else {
			if current.Publication == nil || current.Publication.Validate() != nil || current.Publication.Version == ^uint64(0) || current.Publication.Status == Revoked {
				return ErrConflict
			}
			want := current.Publication.Clone()
			want.Version++
			want.UpdatedAt = p.CreatedAt
			switch c.Action {
			case Revise:
				if c.Specification == nil || c.Specification.Mode != want.Specification.Mode {
					return ErrInvalid
				}
				want.Specification = c.Specification.Clone()
			case Pause:
				if want.Status != Active {
					return ErrConflict
				}
				want.Status = Paused
			case Resume:
				if want.Status != Paused {
					return ErrConflict
				}
				want.Status = Active
			case Revoke:
				want.Status = Revoked
			case Rotate:
				if want.Specification.Mode != Link || after.Link == nil || want.Link.ID == after.Link.ID || !after.Link.IssuedAt.Equal(p.CreatedAt) {
					return ErrInvalid
				}
				want.Link = after.Link
			default:
				return ErrInvalid
			}
			if c.Action != Revise && c.Specification != nil {
				return ErrInvalid
			}
			if !reflect.DeepEqual(want, *after) {
				return ErrInvalid
			}
			if c.Action == Resume && !after.live(now) {
				return ErrDenied
			}
			if (c.Action == Revise || c.Action == Rotate) && !after.Specification.ExpiresAt.IsZero() && !now.Before(after.Specification.ExpiresAt) {
				return ErrDenied
			}
		}
	}
	if len(p.Events) != 1 || !p.Events[0].Valid() || p.Events[0].EventID != p.OperationID || p.Events[0].Action != "sharing."+string(c.Action) {
		return ErrInvalid
	}
	return nil
}
func makePlan(c Command, before, after Snapshot, now, deadline time.Time) (Plan, error) {
	id, err := ticket.RandomID()
	if err != nil {
		return Plan{}, err
	}
	p := after.Publication
	e := audit.Event{SchemaVersion: audit.SchemaVersion, EventID: id, Category: audit.CategoryAuthorization, Action: "sharing." + string(c.Action), Outcome: audit.OutcomeSuccess, TenantID: p.Scope.TenantID, AppID: p.Scope.AppID, StateVersion: p.Version, At: now, Resource: audit.Resource{Type: "publication", ID: p.ID, TenantID: p.Scope.TenantID, AppID: p.Scope.AppID}}
	if before.Approval != nil {
		e.Actor = audit.Identity{ID: before.Approval.ActorID, TenantID: p.Scope.TenantID}
	}
	if after.Grant != nil {
		e.CredentialID = after.Grant.Credential.ID
	}
	return Plan{id, c.Clone(), before.Clone(), after.Clone(), now, deadline, []audit.Event{e}}, nil
}
