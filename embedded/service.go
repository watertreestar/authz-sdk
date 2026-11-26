package embedded

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/watertreestar/authz-sdk/oauthflow"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/sdkerr"
	"github.com/watertreestar/authz-sdk/ticket"
	"github.com/watertreestar/authz-sdk/transition"
)

type Config struct {
	Issuer, AppID, Origin string
	Store                 Store
	Clients               oauthflow.ClientAuthenticationVerifier
	Clock                 func() time.Time
}
type Service struct {
	issuer, appID, origin string
	store                 Store
	clients               oauthflow.ClientAuthenticationVerifier
	now                   func() time.Time
}

func New(c Config) (*Service, error) {
	if !ticket.ValidID(c.Issuer) || !ticket.ValidID(c.AppID) || !ValidOrigin(c.Origin) || c.Store == nil || c.Clients == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	if c.Clock == nil {
		c.Clock = time.Now
	}
	return &Service{c.Issuer, c.AppID, c.Origin, c.Store, c.Clients, c.Clock}, nil
}

type IssueRequest struct {
	TenantID      string        `json:"tenant_id"`
	ClientID      string        `json:"client_id"`
	ParentOrigin  string        `json:"parent_origin"`
	FrameID       string        `json:"frame_id"`
	CodeChallenge string        `json:"code_challenge"`
	Capabilities  []Capability  `json:"capabilities"`
	GrantTTL      time.Duration `json:"-"` // host converts validated grant_ttl_seconds
}

func (s *Service) Issue(ctx context.Context, input oauthflow.ClientAuthenticationInput, r IssueRequest) (ticket.Issued, error) {
	if err := validContext(ctx); err != nil {
		return ticket.Issued{}, err
	}
	scope := ticket.Scope{Issuer: s.issuer, TenantID: r.TenantID, AppID: s.appID, ClientID: r.ClientID}
	if scope.Validate() != nil || !ticket.ValidID(r.FrameID) || !ValidOrigin(r.ParentOrigin) || !validChallenge(r.CodeChallenge) || validCapabilities(r.Capabilities, scope) != nil {
		return ticket.Issued{}, ErrInvalid
	}
	before, err := s.load(ctx, Query{Scope: scope})
	if err != nil {
		return ticket.Issued{}, err
	}
	a := before.Application
	now := s.now()
	if before.Launch != nil || before.Grant != nil || a.Scope != scope || a.eligible(now) != nil || a.Origin != s.origin || !slices.Contains(a.ParentOrigins, r.ParentOrigin) || !subset(a.Allowed, r.Capabilities) {
		return ticket.Issued{}, ErrDenied
	}
	evidence, err := oauthflow.AuthenticateClient(ctx, a.Client, input, s.clients, now)
	if err != nil {
		return ticket.Issued{}, err
	}
	if r.GrantTTL == 0 {
		r.GrantTTL = a.GrantTTL
	}
	if r.GrantTTL <= 0 || r.GrantTTL > a.GrantTTL {
		return ticket.Issued{}, ErrDenied
	}
	exp := earliest(now.Add(a.CodeTTL), a.ExpiresAt)
	draft, err := ticket.Prepare(binding(a, "embed.launch", r.FrameID), ticket.SingleUse, now, exp)
	if err != nil {
		return ticket.Issued{}, err
	}
	hash, _ := transition.Fingerprint(a)
	after := before.Clone()
	after.Launch = &Launch{Code: draft.Record(), AuthorityDigest: hash, ParentOrigin: r.ParentOrigin, FrameID: r.FrameID, CodeChallenge: r.CodeChallenge, Capabilities: slices.Clone(r.Capabilities), GrantTTL: r.GrantTTL}
	p, err := makePlan(before, after, "embed.issued", now, earliest(exp, evidence.VerifiedAt.Add(5*time.Minute), now.Add(time.Minute)))
	if err != nil {
		return ticket.Issued{}, err
	}
	return draft.Publish(func(ticket.Record) error { return s.commit(ctx, p) })
}

type ExchangeRequest struct{ Code, Verifier, FrameID, ParentOrigin, Origin string }

func (s *Service) Exchange(ctx context.Context, r ExchangeRequest) (ticket.Issued, error) {
	if err := validContext(ctx); err != nil {
		return ticket.Issued{}, err
	}
	id, err := ticket.ID(r.Code)
	if err != nil {
		return ticket.Issued{}, ErrCredential
	}
	if r.Origin != s.origin {
		return ticket.Issued{}, ErrDenied
	}
	before, err := s.load(ctx, Query{Scope: ticket.Scope{Issuer: s.issuer, AppID: s.appID}, LaunchID: id})
	if err != nil {
		return ticket.Issued{}, err
	}
	a := before.Application
	now := s.now()
	if a.eligible(now) != nil || a.Origin != s.origin || before.Launch == nil || before.Grant != nil || before.Launch.Code.ID != id {
		return ticket.Issued{}, ErrCredential
	}
	l := before.Launch.Clone()
	if validateLaunch(l, a) != nil || l.FrameID != r.FrameID || l.ParentOrigin != r.ParentOrigin || !verifyChallenge(l.CodeChallenge, r.Verifier) {
		return ticket.Issued{}, ErrCredential
	}
	used, err := ticket.Use(l.Code, r.Code, binding(a, "embed.launch", l.FrameID), now)
	if err != nil {
		return ticket.Issued{}, ErrCredential
	}
	draft, err := ticket.Prepare(binding(a, "embed.access", l.FrameID), ticket.Access, now, earliest(now.Add(l.GrantTTL), a.ExpiresAt))
	if err != nil {
		return ticket.Issued{}, err
	}
	after := before.Clone()
	after.Launch.Code = used
	after.Grant = &Grant{Credential: draft.Record(), LaunchID: id, AuthorityDigest: l.AuthorityDigest, ParentOrigin: l.ParentOrigin, FrameID: l.FrameID, Audience: a.Audience, Capabilities: slices.Clone(l.Capabilities)}
	p, err := makePlan(before, after, "embed.exchanged", now, earliest(l.Code.ExpiresAt, draft.Record().ExpiresAt, a.ExpiresAt, now.Add(time.Minute)))
	if err != nil {
		return ticket.Issued{}, err
	}
	return draft.Publish(func(ticket.Record) error { return s.commit(ctx, p) })
}

// Check is performed on EVERY API request using a route-selected permission
// and a resource resolved by the host. The browser cannot select the permission.
func (s *Service) Check(ctx context.Context, raw, permission string, target resource.Resource) (Grant, error) {
	if err := validContext(ctx); err != nil {
		return Grant{}, err
	}
	id, err := ticket.ID(raw)
	if err != nil {
		return Grant{}, ErrCredential
	}
	state, err := s.load(ctx, Query{Scope: ticket.Scope{Issuer: s.issuer, AppID: s.appID}, GrantID: id})
	if err != nil {
		return Grant{}, err
	}
	a := state.Application
	now := s.now()
	if a.eligible(now) != nil || a.Origin != s.origin || state.Grant == nil || state.Launch == nil || state.Grant.Credential.ID != id {
		return Grant{}, ErrCredential
	}
	g := state.Grant.Clone()
	if validateGrant(g, *state.Launch, a) != nil || ticket.Verify(g.Credential, raw, binding(a, "embed.access", g.FrameID), now) != nil {
		return Grant{}, ErrCredential
	}
	if !ticket.ValidID(permission) || target.Validate() != nil || !contains(g.Capabilities, Capability{permission, target}) {
		return Grant{}, ErrDenied
	}
	return g, nil
}

// Revoke authenticates the owning confidential application again. Revoking a
// launch also revokes its redeemed grant through the parent check on every API.
func (s *Service) Revoke(ctx context.Context, input oauthflow.ClientAuthenticationInput, scope ticket.Scope, id string, grant bool) error {
	if err := validContext(ctx); err != nil {
		return err
	}
	if scope.Issuer != s.issuer || scope.AppID != s.appID || scope.Validate() != nil || !ticket.ValidID(id) {
		return ErrInvalid
	}
	q := Query{Scope: scope}
	if grant {
		q.GrantID = id
	} else {
		q.LaunchID = id
	}
	before, err := s.load(ctx, q)
	if err != nil {
		return err
	}
	a := before.Application
	now := s.now()
	if a.Scope != scope || before.Launch == nil {
		return ErrDenied
	}
	e, err := oauthflow.AuthenticateClient(ctx, a.Client, input, s.clients, now)
	if err != nil {
		return err
	}
	after := before.Clone()
	if grant {
		if after.Grant == nil || after.Grant.Credential.ID != id || after.Grant.Credential.Binding.Scope != scope {
			return ErrDenied
		}
		if after.Grant.Credential.Validate() != nil {
			return ErrInvalid
		}
		if after.Grant.Credential.Status == ticket.Revoked {
			return nil
		}
		after.Grant.Credential, err = ticket.Revoke(after.Grant.Credential, now)
	} else {
		if after.Grant != nil || after.Launch.Code.ID != id || after.Launch.Code.Binding.Scope != scope {
			return ErrDenied
		}
		if after.Launch.Code.Validate() != nil {
			return ErrInvalid
		}
		if after.Launch.Code.Status == ticket.Revoked {
			return nil
		}
		after.Launch.Code, err = ticket.Revoke(after.Launch.Code, now)
	}
	if err != nil {
		return err
	}
	p, err := makePlan(before, after, "embed.revoked", now, earliest(e.VerifiedAt.Add(5*time.Minute), now.Add(time.Minute)))
	if err != nil {
		return err
	}
	return s.commit(ctx, p)
}
func (s *Service) load(ctx context.Context, q Query) (Snapshot, error) {
	state, err := s.store.Load(ctx, q)
	if ctx.Err() != nil {
		return Snapshot{}, ctx.Err()
	}
	if err != nil {
		if errors.Is(err, ErrCredential) || errors.Is(err, ErrDenied) {
			return Snapshot{}, err
		}
		return Snapshot{}, errors.Join(ErrUnavailable, err)
	}
	if state.Application.Scope.Issuer != s.issuer || state.Application.Scope.AppID != s.appID {
		return Snapshot{}, ErrDenied
	}
	return state.Clone(), nil
}
func (s *Service) commit(ctx context.Context, p Plan) error {
	if err := validContext(ctx); err != nil {
		return err
	}
	if err := p.Validate(p.Before, s.now()); err != nil {
		return err
	}
	digest, err := p.Digest()
	if err != nil {
		return err
	}
	r, err := s.store.Commit(ctx, p)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.Check(p.OperationID, digest, p.CreatedAt, p.NotAfter)
}
func validContext(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalid
	}
	return ctx.Err()
}
func earliest(values ...time.Time) time.Time {
	m := values[0]
	for _, v := range values[1:] {
		if v.Before(m) {
			m = v
		}
	}
	return m
}
