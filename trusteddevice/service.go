package trusteddevice

import (
	"context"
	"errors"
	"time"

	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/risk"
	"github.com/watertreestar/authz-sdk/sdkerr"
	"github.com/watertreestar/authz-sdk/ticket"
	"github.com/watertreestar/authz-sdk/transition"
)

type Config struct {
	Issuer, AppID string
	Store         Store
	Clock         func() time.Time
}
type Service struct {
	issuer, appID string
	store         Store
	now           func() time.Time
}

func New(c Config) (*Service, error) {
	if !ticket.ValidID(c.Issuer) || !ticket.ValidID(c.AppID) || c.Store == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	if c.Clock == nil {
		c.Clock = time.Now
	}
	return &Service{c.Issuer, c.AppID, c.Store, c.Clock}, nil
}

type EnrollRequest struct {
	Access                   loginstate.Access
	ProofID, DeviceID, Label string
}

// Enroll requires already verified access plus a durable fresh, single-use
// EnrollmentScene proof. It returns the random device credential only after
// confirmed atomic persistence. Access/Proof must never be decoded from JSON.
func (s *Service) Enroll(ctx context.Context, r EnrollRequest) (ticket.Issued, error) {
	if err := validContext(ctx); err != nil {
		return ticket.Issued{}, err
	}
	owner, err := OwnerOf(r.Access.Binding)
	if err != nil {
		return ticket.Issued{}, err
	}
	if !ticket.ValidID(r.ProofID) || !ticket.ValidID(r.DeviceID) || len(r.Label) > 128 || (r.Label != "" && !ticket.ValidID(r.Label)) {
		return ticket.Issued{}, ErrInvalid
	}
	before, err := s.load(ctx, Query{Owner: owner, TokenID: r.Access.TokenID, ProofID: r.ProofID})
	if err != nil {
		return ticket.Issued{}, err
	}
	now := s.now()
	if before.Device != nil || before.Proof == nil || before.Proof.ID != r.ProofID {
		return ticket.Issued{}, ErrDenied
	}
	tr, err := verifyEnrollment(before, r.Access, now)
	if err != nil {
		return ticket.Issued{}, err
	}
	expires := tr.State.Windows[0].AuthenticatedAt.Add(before.Policy.TTL)
	draft, err := ticket.Prepare(binding(owner, r.DeviceID), ticket.Access, now, expires)
	if err != nil {
		return ticket.Issued{}, err
	}
	after := before.Clone()
	after.Proof = tr.Proof
	digest, _ := transition.Fingerprint(before.Policy)
	after.Device = &Record{Credential: draft.Record(), DeviceID: r.DeviceID, Label: r.Label, ProofID: r.ProofID, PolicyDigest: digest, AuthVersion: before.Security.AuthVersion, ClientPolicyVersion: before.Security.ClientPolicyVersion}
	p, err := makePlan(before, after, r.Access, "device.enrolled", now, earliest(now.Add(time.Minute), tr.NotAfter, expires))
	if err != nil {
		return ticket.Issued{}, err
	}
	return draft.Publish(func(ticket.Record) error { return s.commit(ctx, p) })
}

// Verify may run before a new login, after the host has securely resolved the
// account. Failure returns NO trusted risk signal. It never renews the expiry,
// upgrades assurance, or treats a device ID/User-Agent as possession evidence.
func (s *Service) Verify(ctx context.Context, owner Owner, raw string) (risk.Device, error) {
	if err := validContext(ctx); err != nil {
		return risk.Device{}, err
	}
	id, err := ticket.ID(raw)
	if err != nil {
		return risk.Device{}, ErrDenied
	}
	state, err := s.load(ctx, Query{Owner: owner, CredentialID: id})
	if err != nil {
		return risk.Device{}, err
	}
	now := s.now()
	r := state.Device
	if r == nil || r.Credential.ID != id || r.Owner() != owner || !live(state, *r, now) || ticket.Verify(r.Credential, raw, binding(owner, r.DeviceID), now) != nil {
		return risk.Device{}, ErrDenied
	}
	return risk.Device{ID: r.DeviceID, Known: true, Trusted: true}, nil
}

func (s *Service) Revoke(ctx context.Context, a loginstate.Access, id string) error {
	if err := validContext(ctx); err != nil {
		return err
	}
	owner, err := OwnerOf(a.Binding)
	if err != nil {
		return err
	}
	if !ticket.ValidID(id) {
		return ErrInvalid
	}
	before, err := s.load(ctx, Query{Owner: owner, TokenID: a.TokenID, CredentialID: id})
	if err != nil {
		return err
	}
	now := s.now()
	e, err := validateLogin(before, a, now)
	if err != nil {
		return err
	}
	if before.Device == nil || before.Device.Owner() != owner || before.Device.Credential.ID != id {
		return ErrDenied
	}
	if before.Device.Validate() != nil {
		return ErrInvalid
	}
	if before.Device.Credential.Status == ticket.Revoked {
		return nil
	}
	r, err := ticket.Revoke(before.Device.Credential, now)
	if err != nil {
		return err
	}
	after := before.Clone()
	after.Device.Credential = r
	p, err := makePlan(before, after, a, "device.revoked", now, earliest(now.Add(time.Minute), a.ExpiresAt, e.SessionDeadline, e.FamilyDeadline, e.IdleDeadline))
	if err != nil {
		return err
	}
	return s.commit(ctx, p)
}

type Devices struct {
	Items      []Info
	NextCursor string
}

func (s *Service) List(ctx context.Context, a loginstate.Access, cursor string, limit int) (Devices, error) {
	if err := validContext(ctx); err != nil {
		return Devices{}, err
	}
	owner, err := OwnerOf(a.Binding)
	if err != nil {
		return Devices{}, err
	}
	if !s.owns(owner) || limit < 1 || limit > 100 || (cursor != "" && !ticket.ValidID(cursor)) {
		return Devices{}, ErrInvalid
	}
	page, err := s.store.List(ctx, ListQuery{owner, a.TokenID, cursor, limit})
	if ctx.Err() != nil {
		return Devices{}, ctx.Err()
	}
	if err != nil {
		return Devices{}, errors.Join(ErrUnavailable, err)
	}
	now := s.now()
	if _, err := validateLogin(page.Snapshot, a, now); err != nil {
		return Devices{}, err
	}
	if len(page.Devices) > limit || (page.NextCursor != "" && !ticket.ValidID(page.NextCursor)) {
		return Devices{}, ErrInvalid
	}
	result := Devices{NextCursor: page.NextCursor, Items: make([]Info, 0, len(page.Devices))}
	seen := map[string]bool{}
	for _, r := range page.Devices {
		if r.Validate() != nil || r.Owner() != owner || seen[r.Credential.ID] {
			return Devices{}, ErrInvalid
		}
		seen[r.Credential.ID] = true
		result.Items = append(result.Items, info(page.Snapshot, r, now))
	}
	return result, nil
}
func (s *Service) owns(o Owner) bool {
	return o.Validate() == nil && o.Scope.Issuer == s.issuer && o.Scope.AppID == s.appID
}
func (s *Service) load(ctx context.Context, q Query) (Snapshot, error) {
	if !s.owns(q.Owner) {
		return Snapshot{}, ErrDenied
	}
	v, err := s.store.Load(ctx, q)
	if ctx.Err() != nil {
		return Snapshot{}, ctx.Err()
	}
	if err != nil {
		return Snapshot{}, errors.Join(ErrUnavailable, err)
	}
	if err := validateOwner(v, q.Owner); err != nil {
		return Snapshot{}, err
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
		if !v.IsZero() && v.Before(first) {
			first = v
		}
	}
	return first
}
