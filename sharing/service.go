package sharing

import (
	"context"
	"errors"
	"reflect"
	"time"

	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/embedded"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/sdkerr"
	"github.com/watertreestar/authz-sdk/ticket"
	"github.com/watertreestar/authz-sdk/transition"
)

type Config struct {
	Issuer, AppID, Origin string
	Store                 Store
	Authorizer            Authorizer
	Clock                 func() time.Time
}
type Service struct {
	issuer, appID, origin string
	store                 Store
	authorizer            Authorizer
	now                   func() time.Time
}

func New(c Config) (*Service, error) {
	if !ticket.ValidID(c.Issuer) || !ticket.ValidID(c.AppID) || !embedded.ValidOrigin(c.Origin) || c.Store == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	if c.Clock == nil {
		c.Clock = time.Now
	}
	return &Service{c.Issuer, c.AppID, c.Origin, c.Store, c.Authorizer, c.Clock}, nil
}

type Published struct {
	Publication View
	Link        ticket.Issued
}

func (s *Service) Publish(ctx context.Context, actor authn.SecurityContext, spec Specification) (Published, error) {
	return s.change(ctx, actor, Publish, "", &spec)
}
func (s *Service) Revise(ctx context.Context, actor authn.SecurityContext, id string, spec Specification) (Published, error) {
	return s.change(ctx, actor, Revise, id, &spec)
}
func (s *Service) Rotate(ctx context.Context, actor authn.SecurityContext, id string) (Published, error) {
	return s.change(ctx, actor, Rotate, id, nil)
}
func (s *Service) Pause(ctx context.Context, actor authn.SecurityContext, id string) error {
	_, err := s.change(ctx, actor, Pause, id, nil)
	return err
}
func (s *Service) Resume(ctx context.Context, actor authn.SecurityContext, id string) error {
	_, err := s.change(ctx, actor, Resume, id, nil)
	return err
}
func (s *Service) Revoke(ctx context.Context, actor authn.SecurityContext, id string) error {
	_, err := s.change(ctx, actor, Revoke, id, nil)
	return err
}

func (s *Service) change(ctx context.Context, actor authn.SecurityContext, action Action, id string, spec *Specification) (Published, error) {
	if err := validContext(ctx); err != nil {
		return Published{}, err
	}
	if s.authorizer == nil || !ticket.ValidID(actor.Principal.ID) || !ticket.ValidID(actor.Principal.TenantID) || (actor.Principal.Type != authn.PrincipalUser && actor.Principal.Type != authn.PrincipalService) {
		return Published{}, ErrDenied
	}
	scope := Scope{s.issuer, actor.Principal.TenantID, s.appID}
	if spec != nil {
		normalized := spec.normalized()
		if err := normalized.Validate(scope); err != nil {
			return Published{}, err
		}
		spec = &normalized
	}
	if action == Publish {
		var err error
		id, err = ticket.RandomID()
		if err != nil {
			return Published{}, err
		}
	} else if !ticket.ValidID(id) {
		return Published{}, ErrInvalid
	}
	q := Query{Scope: scope, PublicationID: id}
	initial, err := s.load(ctx, q)
	if err != nil {
		return Published{}, err
	}
	if initial.Grant != nil || initial.Approval != nil || (action == Publish && initial.Publication != nil) || (action != Publish && initial.Publication == nil) {
		return Published{}, ErrConflict
	}
	if initial.Publication != nil && (initial.Publication.Validate() != nil || initial.Publication.ID != id || initial.Publication.Scope != scope) {
		return Published{}, ErrDenied
	}
	c := Command{Action: action, Scope: scope, PublicationID: id, Before: initial.Publication, Specification: spec}.Clone()
	approval, err := s.authorizer.AuthorizeSharing(ctx, actor, c.Clone())
	if ctx.Err() != nil {
		return Published{}, ctx.Err()
	}
	if err != nil {
		return Published{}, err
	}
	digest, err := c.Digest()
	if err != nil {
		return Published{}, err
	}
	if !ticket.ValidID(approval.ID) || approval.ActorID != actor.Principal.ID || approval.CommandDigest != digest {
		return Published{}, ErrDenied
	}
	q.ApprovalID = approval.ID
	before, err := s.load(ctx, q)
	if err != nil {
		return Published{}, err
	}
	if before.Grant != nil || !reflect.DeepEqual(before.Publication, initial.Publication) || !reflect.DeepEqual(before.Approval, &approval) {
		return Published{}, ErrConflict
	}
	now := s.now()
	after := before.Clone()
	if action == Publish {
		after.Publication = &Publication{ID: id, Scope: scope, Version: 1, Status: Active, Specification: spec.Clone(), CreatedAt: now, UpdatedAt: now}
	} else {
		if after.Publication.Version == ^uint64(0) || after.Publication.Status == Revoked {
			return Published{}, ErrConflict
		}
		after.Publication.Version++
		after.Publication.UpdatedAt = now
		switch action {
		case Revise:
			after.Publication.Specification = spec.Clone()
		case Pause:
			after.Publication.Status = Paused
		case Resume:
			after.Publication.Status = Active
		case Revoke:
			after.Publication.Status = Revoked
		case Rotate:
		default:
			return Published{}, ErrInvalid
		}
	}
	var draft *ticket.Draft
	if (action == Publish && spec.Mode == Link) || action == Rotate {
		draft, err = ticket.Prepare(binding(*after.Publication, "sharing.link"), ticket.PersistentAccess, now, time.Time{})
		if err != nil {
			return Published{}, err
		}
		r := draft.Record()
		after.Publication.Link = &r
	}
	after.Approval.Consumed = true
	after.Approval.Version++
	deadline := earliest(now.Add(time.Minute), approval.ExpiresAt)
	if action != Pause && action != Revoke {
		deadline = earliest(deadline, after.Publication.Specification.ExpiresAt)
	}
	p, err := makePlan(c, before, after, now, deadline)
	if err != nil {
		return Published{}, err
	}
	result := Published{Publication: after.Publication.View()}
	if draft != nil {
		result.Link, err = draft.Publish(func(ticket.Record) error { return s.commit(ctx, p) })
		if err != nil {
			return Published{}, err
		}
		result.Link.ExpiresAt = after.Publication.Specification.ExpiresAt
	} else if err = s.commit(ctx, p); err != nil {
		return Published{}, err
	}
	return result, nil
}

// CheckAnonymous applies a currently published visitor policy without accepting
// credentials or creating a fabricated user. Permission/operation are selected
// by the trusted route; target must describe the actual server-side resource.
func (s *Service) CheckAnonymous(ctx context.Context, id, permission string, target resource.Resource, operation Operation) (Authorization, error) {
	if err := validContext(ctx); err != nil {
		return Authorization{}, err
	}
	if !ticket.ValidID(id) {
		return Authorization{}, ErrInvalid
	}
	state, err := s.load(ctx, Query{Scope: Scope{Issuer: s.issuer, AppID: s.appID, TenantID: target.TenantID}, PublicationID: id})
	if err != nil {
		return Authorization{}, err
	}
	p := state.Publication
	if p == nil || p.ID != id || !p.live(s.now()) || p.Specification.Mode != Anonymous {
		return Authorization{}, ErrDenied
	}
	if !contains(p.Specification.Capabilities, Capability{permission, target, operation}) {
		return Authorization{}, ErrDenied
	}
	return authorization(*p, "", p.Specification.ExpiresAt, p.Specification.Capabilities), nil
}

// Check accepts either the current long-lived share key or a derived short
// credential. Both are publication access, not user or external-client identity.
func (s *Service) Check(ctx context.Context, raw, permission string, target resource.Resource, operation Operation) (Authorization, error) {
	state, err := s.credential(ctx, raw, false)
	if err != nil {
		return Authorization{}, err
	}
	p := state.Publication
	caps := p.Specification.Capabilities
	expiry := p.Specification.ExpiresAt
	id := p.Link.ID
	if state.Grant != nil {
		caps = state.Grant.Capabilities
		expiry = earliest(expiry, state.Grant.Credential.ExpiresAt)
		id = state.Grant.Credential.ID
	}
	if !contains(caps, Capability{permission, target, operation}) {
		return Authorization{}, ErrDenied
	}
	return authorization(*p, id, expiry, caps), nil
}

type ExchangeRequest struct {
	Origin       string
	Capabilities []Capability
	TTL          time.Duration
}

// Exchange rechecks a LONG share key and narrows authority. Empty Capabilities
// select the publication's configured set. A short credential cannot refresh
// itself, gain permissions or be presented as the parent share key.
func (s *Service) Exchange(ctx context.Context, raw string, r ExchangeRequest) (ticket.Issued, error) {
	if r.Origin != s.origin {
		return ticket.Issued{}, ErrDenied
	}
	before, err := s.credential(ctx, raw, true)
	if err != nil {
		return ticket.Issued{}, err
	}
	p := before.Publication
	if len(r.Capabilities) == 0 {
		r.Capabilities = cloneCaps(p.Specification.Capabilities)
	}
	if validateCaps(r.Capabilities, p.Scope) != nil || !subset(p.Specification.Capabilities, r.Capabilities) {
		return ticket.Issued{}, ErrDenied
	}
	if r.TTL == 0 {
		r.TTL = p.Specification.GrantTTL
	}
	if r.TTL <= 0 || r.TTL > p.Specification.GrantTTL {
		return ticket.Issued{}, ErrDenied
	}
	now := s.now()
	expires := earliest(now.Add(r.TTL), p.Specification.ExpiresAt)
	draft, err := ticket.Prepare(binding(*p, "sharing.access"), ticket.Access, now, expires)
	if err != nil {
		return ticket.Issued{}, err
	}
	digest, _ := transition.Fingerprint(*p)
	after := before.Clone()
	after.Grant = &Grant{Credential: draft.Record(), PublicationID: p.ID, PublicationDigest: digest, LinkID: p.Link.ID, Capabilities: cloneCaps(r.Capabilities)}
	command := Command{Action: Exchange, Scope: p.Scope, PublicationID: p.ID, Before: p}
	plan, err := makePlan(command, before, after, now, earliest(now.Add(time.Minute), expires))
	if err != nil {
		return ticket.Issued{}, err
	}
	return draft.Publish(func(ticket.Record) error { return s.commit(ctx, plan) })
}

// FramePolicy exposes only the current embedding header for a public bootstrap.
// It does NOT authorize data and must not be used to skip Check/CheckAnonymous.
func (s *Service) FramePolicy(ctx context.Context, id string) (string, error) {
	if err := validContext(ctx); err != nil {
		return "", err
	}
	if !ticket.ValidID(id) {
		return "", ErrInvalid
	}
	v, err := s.load(ctx, Query{Scope: Scope{Issuer: s.issuer, AppID: s.appID}, PublicationID: id})
	if err != nil {
		return "", err
	}
	if v.Publication == nil || v.Publication.ID != id || !v.Publication.live(s.now()) {
		return "", ErrDenied
	}
	if v.Publication.Specification.AllowAnyParent {
		return "frame-ancestors https:", nil
	}
	return embedded.FrameAncestors(v.Publication.Specification.ParentOrigins)
}
func (s *Service) credential(ctx context.Context, raw string, longOnly bool) (Snapshot, error) {
	if err := validContext(ctx); err != nil {
		return Snapshot{}, err
	}
	id, err := ticket.ID(raw)
	if err != nil {
		return Snapshot{}, ErrCredential
	}
	v, err := s.load(ctx, Query{Scope: Scope{Issuer: s.issuer, AppID: s.appID}, CredentialID: id})
	if err != nil {
		return Snapshot{}, err
	}
	p := v.Publication
	now := s.now()
	if p == nil || !p.live(now) || p.Specification.Mode != Link || v.Approval != nil {
		return Snapshot{}, ErrCredential
	}
	if v.Grant != nil {
		if longOnly || v.Grant.Credential.ID != id || v.Grant.validate(*p) != nil || ticket.Verify(v.Grant.Credential, raw, binding(*p, "sharing.access"), now) != nil {
			return Snapshot{}, ErrCredential
		}
	} else if p.Link.ID != id || ticket.Verify(*p.Link, raw, binding(*p, "sharing.link"), now) != nil {
		return Snapshot{}, ErrCredential
	}
	return v, nil
}
func (s *Service) load(ctx context.Context, q Query) (Snapshot, error) {
	v, err := s.store.Load(ctx, q)
	if ctx.Err() != nil {
		return Snapshot{}, ctx.Err()
	}
	if err != nil {
		if errors.Is(err, ErrCredential) || errors.Is(err, ErrDenied) {
			return Snapshot{}, err
		}
		return Snapshot{}, errors.Join(ErrUnavailable, err)
	}
	if (q.CredentialID == "" && v.Grant != nil) || (v.Approval != nil && (q.ApprovalID == "" || v.Approval.ID != q.ApprovalID)) {
		return Snapshot{}, ErrDenied
	}
	if v.Publication != nil && (v.Publication.Scope.Issuer != s.issuer || v.Publication.Scope.AppID != s.appID || (q.Scope.TenantID != "" && v.Publication.Scope.TenantID != q.Scope.TenantID)) {
		return Snapshot{}, ErrDenied
	}
	return v.Clone(), nil
}
func (s *Service) commit(ctx context.Context, p Plan) error {
	if err := validContext(ctx); err != nil {
		return err
	}
	if err := p.Validate(p.Before, s.now()); err != nil {
		return err
	}
	d, err := p.Digest()
	if err != nil {
		return err
	}
	r, err := s.store.Commit(ctx, p)
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return r.Check(p.OperationID, d, p.CreatedAt, p.NotAfter)
}
func validContext(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalid
	}
	return ctx.Err()
}
func earliest(first time.Time, rest ...time.Time) time.Time {
	for _, v := range rest {
		if !v.IsZero() && (first.IsZero() || v.Before(first)) {
			first = v
		}
	}
	return first
}
