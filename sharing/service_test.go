package sharing

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/ticket"
	"github.com/watertreestar/authz-sdk/transition"
)

type testStore struct {
	mu               sync.Mutex
	pubs             map[string]Publication
	grants           map[string]Grant
	links            map[string]string
	approvals        map[string]Approval
	events           []audit.Event
	last             Plan
	now              time.Time
	fail, badReceipt bool
	beforeCommit     func(*testStore, Plan)
}

func (s *testStore) snapshot(q Query) (Snapshot, error) {
	v := Snapshot{}
	if q.CredentialID != "" {
		if g, ok := s.grants[q.CredentialID]; ok {
			c := g.Clone()
			v.Grant = &c
			q.PublicationID = g.PublicationID
		} else if id, ok := s.links[q.CredentialID]; ok {
			q.PublicationID = id
		} else {
			return Snapshot{}, ErrCredential
		}
	}
	if p, ok := s.pubs[q.PublicationID]; ok {
		c := p.Clone()
		v.Publication = &c
	}
	if a, ok := s.approvals[q.ApprovalID]; ok {
		v.Approval = &a
	}
	return v, nil
}
func (s *testStore) Load(_ context.Context, q Query) (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshot(q)
}
func (s *testStore) Commit(_ context.Context, p Plan) (transition.CommitReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return transition.CommitReceipt{}, ErrUnavailable
	}
	if s.beforeCommit != nil {
		s.beforeCommit(s, p)
	}
	q := Query{Scope: p.Command.Scope, PublicationID: p.Command.PublicationID}
	if p.Before.Approval != nil {
		q.ApprovalID = p.Before.Approval.ID
	}
	current, err := s.snapshot(q)
	if err != nil {
		return transition.CommitReceipt{}, err
	}
	if err = p.Validate(current, s.now); err != nil {
		return transition.CommitReceipt{}, err
	}
	if p.After.Grant != nil {
		if _, ok := s.grants[p.After.Grant.Credential.ID]; ok {
			return transition.CommitReceipt{}, ErrConflict
		}
		if _, ok := s.links[p.After.Grant.Credential.ID]; ok {
			return transition.CommitReceipt{}, ErrConflict
		}
	}
	newLink := p.After.Publication.Link
	if newLink != nil && (p.Before.Publication == nil || p.Before.Publication.Link == nil || p.Before.Publication.Link.ID != newLink.ID) {
		if _, ok := s.links[newLink.ID]; ok {
			return transition.CommitReceipt{}, ErrConflict
		}
		if _, ok := s.grants[newLink.ID]; ok {
			return transition.CommitReceipt{}, ErrConflict
		}
	}
	s.pubs[p.After.Publication.ID] = p.After.Publication.Clone()
	if newLink != nil {
		s.links[newLink.ID] = p.After.Publication.ID
	}
	if p.After.Grant != nil {
		s.grants[p.After.Grant.Credential.ID] = p.After.Grant.Clone()
	}
	if p.After.Approval != nil {
		s.approvals[p.After.Approval.ID] = *p.After.Approval
	}
	s.events = append(s.events, audit.Clone(p.Events)...)
	s.last = p
	d, err := p.Digest()
	if s.badReceipt {
		d = "wrong"
	}
	return transition.CommitReceipt{OperationID: p.OperationID, Digest: d, CommittedAt: s.now}, err
}

type fixture struct {
	service *Service
	store   *testStore
	actor   authn.SecurityContext
	spec    Specification
}

func setup(t *testing.T) fixture {
	t.Helper()
	s := &testStore{pubs: map[string]Publication{}, grants: map[string]Grant{}, links: map[string]string{}, approvals: map[string]Approval{}, now: time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)}
	authorize := AuthorizerFunc(func(_ context.Context, actor authn.SecurityContext, c Command) (Approval, error) {
		if actor.Principal.ID != "publisher" {
			return Approval{}, ErrDenied
		}
		id, err := ticket.RandomID()
		if err != nil {
			return Approval{}, err
		}
		d, err := c.Digest()
		if err != nil {
			return Approval{}, err
		}
		a := Approval{ID: id, ActorID: actor.Principal.ID, CommandDigest: d, Version: 1, Enabled: true, ExpiresAt: s.now.Add(time.Minute)}
		s.mu.Lock()
		s.approvals[id] = a
		s.mu.Unlock()
		return a, nil
	})
	v, err := New(Config{Issuer: "issuer", AppID: "reports", Origin: "https://reports.example", Store: s, Authorizer: authorize, Clock: func() time.Time { return s.now }})
	if err != nil {
		t.Fatal(err)
	}
	actor := authn.SecurityContext{Principal: authn.Principal{Type: authn.PrincipalUser, ID: "publisher", TenantID: "tenant"}}
	caps := []Capability{{Permission: "report.read", Resource: resource.Resource{TenantID: "tenant", AppID: "reports", Kind: "published-report", ID: "42"}, Operation: Read}, {Permission: "report.export", Resource: resource.Resource{TenantID: "tenant", AppID: "reports", Kind: "published-report", ID: "42"}, Operation: Read}}
	return fixture{v, s, actor, Specification{Mode: Link, Capabilities: caps, ParentOrigins: []string{"https://portal.example"}}}
}
func (f fixture) publish(t *testing.T) Published {
	t.Helper()
	p, err := f.service.Publish(context.Background(), f.actor, f.spec)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func (f fixture) check(raw string) error {
	_, err := f.service.Check(context.Background(), raw, "report.read", f.spec.Capabilities[0].Resource, Read)
	return err
}
func (f fixture) exchange(t *testing.T, key string) ticket.Issued {
	t.Helper()
	g, err := f.service.Exchange(context.Background(), key, ExchangeRequest{Origin: "https://reports.example", Capabilities: []Capability{f.spec.Capabilities[0]}, TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestAnonymousPolicyIsScopedAndDefaultsReadOnly(t *testing.T) {
	f := setup(t)
	f.spec.Mode = Anonymous
	p := f.publish(t)
	if p.Link.Value != "" || p.Publication.Specification.Access != ReadOnly {
		t.Fatal("wrong anonymous default")
	}
	target := f.spec.Capabilities[0].Resource
	if _, err := f.service.CheckAnonymous(context.Background(), p.Publication.ID, "report.read", target, Read); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.CheckAnonymous(context.Background(), p.Publication.ID, "report.read", target, Write); err == nil {
		t.Fatal("read capability became write")
	}
	for _, mutate := range []func(*resource.Resource){func(r *resource.Resource) { r.ID = "43" }, func(r *resource.Resource) { r.TenantID = "other" }, func(r *resource.Resource) { r.AppID = "other" }, func(r *resource.Resource) { r.ProjectID = "other" }} {
		r := target
		mutate(&r)
		if _, err := f.service.CheckAnonymous(context.Background(), p.Publication.ID, "report.read", r, Read); err == nil {
			t.Fatal("anonymous scope widened")
		}
	}
	f.store.now = f.store.now.Add(365 * 24 * time.Hour)
	if _, err := f.service.CheckAnonymous(context.Background(), p.Publication.ID, "report.read", target, Read); err != nil {
		t.Fatal("publication depended on login expiry", err)
	}
	if err := f.service.Pause(context.Background(), f.actor, p.Publication.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.CheckAnonymous(context.Background(), p.Publication.ID, "report.read", target, Read); err == nil {
		t.Fatal("paused publication")
	}
}
func TestShareKeyAndShortCredentialNarrowing(t *testing.T) {
	f := setup(t)
	p := f.publish(t)
	if err := f.check(p.Link.Value); err != nil {
		t.Fatal(err)
	}
	g := f.exchange(t, p.Link.Value)
	if err := f.check(g.Value); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Check(context.Background(), g.Value, "report.export", f.spec.Capabilities[0].Resource, Read); err == nil {
		t.Fatal("derived credential regained omitted permission")
	}
	if _, err := f.service.Exchange(context.Background(), g.Value, ExchangeRequest{Origin: "https://reports.example"}); err == nil {
		t.Fatal("short credential refreshed itself")
	}
	for _, r := range []ExchangeRequest{{Origin: "https://evil.example"}, {Origin: "https://reports.example", TTL: 2 * time.Hour}, {Origin: "https://reports.example", Capabilities: []Capability{{Permission: "report.delete", Resource: f.spec.Capabilities[0].Resource, Operation: Write}}}} {
		if _, err := f.service.Exchange(context.Background(), p.Link.Value, r); err == nil {
			t.Fatal("exchange widened authority")
		}
	}
	f.store.now = g.ExpiresAt
	if err := f.check(g.Value); err == nil {
		t.Fatal("short expiry is not exclusive")
	}
	if err := f.check(p.Link.Value); err != nil {
		t.Fatal(err)
	}
	f.exchange(t, p.Link.Value) // a new short credential needs only B's backend
	b, _ := json.Marshal(p.Publication)
	if strings.Contains(string(b), f.store.pubs[p.Publication.ID].Link.Digest) || strings.Contains(string(b), p.Link.Value) {
		t.Fatal("management metadata leaked credential")
	}
}
func TestPublicationLifecycleInvalidatesDerivedCredentials(t *testing.T) {
	for _, action := range []string{"pause-resume", "rotate", "revoke", "revise", "expire"} {
		t.Run(action, func(t *testing.T) {
			f := setup(t)
			if action == "expire" {
				f.spec.ExpiresAt = f.store.now.Add(time.Hour)
			}
			p := f.publish(t)
			g := f.exchange(t, p.Link.Value)
			switch action {
			case "pause-resume":
				if err := f.service.Pause(context.Background(), f.actor, p.Publication.ID); err != nil {
					t.Fatal(err)
				}
				if err := f.check(p.Link.Value); err == nil {
					t.Fatal("paused key")
				}
				if err := f.service.Resume(context.Background(), f.actor, p.Publication.ID); err != nil {
					t.Fatal(err)
				}
				if err := f.check(p.Link.Value); err != nil {
					t.Fatal(err)
				}
			case "rotate":
				next, err := f.service.Rotate(context.Background(), f.actor, p.Publication.ID)
				if err != nil {
					t.Fatal(err)
				}
				if err = f.check(p.Link.Value); err == nil {
					t.Fatal("old key survived rotation")
				}
				if err = f.check(next.Link.Value); err != nil {
					t.Fatal(err)
				}
			case "revoke":
				if err := f.service.Revoke(context.Background(), f.actor, p.Publication.ID); err != nil {
					t.Fatal(err)
				}
				if err := f.service.Resume(context.Background(), f.actor, p.Publication.ID); err == nil {
					t.Fatal("revocation resurrected")
				}
			case "revise":
				spec := f.spec.Clone()
				spec.Capabilities = spec.Capabilities[:1]
				if _, err := f.service.Revise(context.Background(), f.actor, p.Publication.ID, spec); err != nil {
					t.Fatal(err)
				}
				if _, err := f.service.Check(context.Background(), p.Link.Value, "report.export", f.spec.Capabilities[0].Resource, Read); err == nil {
					t.Fatal("removed permission survived")
				}
			case "expire":
				f.store.now = f.spec.ExpiresAt
				if err := f.check(p.Link.Value); err == nil {
					t.Fatal("expired key")
				}
			}
			if err := f.check(g.Value); err == nil {
				t.Fatal("old derived authorization survived publication change")
			}
		})
	}
}
func TestWritesRequireExplicitPublicationAndOperation(t *testing.T) {
	f := setup(t)
	f.spec.Capabilities = append(f.spec.Capabilities, Capability{"report.comment", f.spec.Capabilities[0].Resource, Write})
	if _, err := f.service.Publish(context.Background(), f.actor, f.spec); err == nil {
		t.Fatal("default allowed writing")
	}
	f.spec.Access = ReadWrite
	p := f.publish(t)
	if _, err := f.service.Check(context.Background(), p.Link.Value, "report.comment", f.spec.Capabilities[0].Resource, Write); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Check(context.Background(), p.Link.Value, "report.comment", f.spec.Capabilities[0].Resource, Read); err == nil {
		t.Fatal("write disguised as read")
	}
}
func TestManagementApprovalAndTransactionalFailure(t *testing.T) {
	for _, mode := range []string{"unauthorized", "unconfirmed", "wrong receipt", "disabled approval", "approval replay"} {
		t.Run(mode, func(t *testing.T) {
			f := setup(t)
			switch mode {
			case "unauthorized":
				f.actor.Principal.ID = "visitor"
			case "unconfirmed":
				f.store.fail = true
			case "wrong receipt":
				f.store.badReceipt = true
			case "disabled approval":
				f.store.beforeCommit = func(s *testStore, p Plan) {
					a := s.approvals[p.Before.Approval.ID]
					a.Enabled = false
					s.approvals[a.ID] = a
				}
			case "approval replay":
				p := f.publish(t)
				if p.Link.Value == "" {
					t.Fatal("missing key")
				}
				if _, err := f.store.Commit(context.Background(), f.store.last); err == nil {
					t.Fatal("approval consumed twice")
				}
				return
			}
			p, err := f.service.Publish(context.Background(), f.actor, f.spec)
			if err == nil || p.Link.Value != "" {
				t.Fatal("unauthorized/unconfirmed publication", err)
			}
		})
	}
}
func TestExchangeCommitFencesConcurrentRevocation(t *testing.T) {
	f := setup(t)
	p := f.publish(t)
	f.store.beforeCommit = func(s *testStore, plan Plan) {
		if plan.Command.Action == Exchange {
			v := s.pubs[p.Publication.ID]
			v.Status = Revoked
			v.Version++
			s.pubs[v.ID] = v
		}
	}
	g, err := f.service.Exchange(context.Background(), p.Link.Value, ExchangeRequest{Origin: "https://reports.example"})
	if err == nil || g.Value != "" || len(f.store.grants) != 0 {
		t.Fatal("concurrent revocation was bypassed")
	}
}
func TestCorruptSnapshotsAndCancelledRequestsFailClosed(t *testing.T) {
	f := setup(t)
	p := f.publish(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.service.Check(ctx, p.Link.Value, "report.read", f.spec.Capabilities[0].Resource, Read); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	v := f.store.pubs[p.Publication.ID]
	v.Scope.TenantID = "other"
	f.store.pubs[v.ID] = v
	if err := f.check(p.Link.Value); err == nil {
		t.Fatal("corrupt tenant binding")
	}
}
func TestFramePolicyRequiresExplicitChoice(t *testing.T) {
	f := setup(t)
	f.spec.ParentOrigins = nil
	p := f.publish(t)
	value, err := f.service.FramePolicy(context.Background(), p.Publication.ID)
	if err != nil || value != "frame-ancestors 'none'" {
		t.Fatal(value, err)
	}
	f.spec.AllowAnyParent = true
	p = f.publish(t)
	value, err = f.service.FramePolicy(context.Background(), p.Publication.ID)
	if err != nil || value != "frame-ancestors https:" {
		t.Fatal(value, err)
	}
	f.spec.ParentOrigins = []string{"https://portal.example"}
	if _, err = f.service.Publish(context.Background(), f.actor, f.spec); err == nil {
		t.Fatal("ambiguous origin policy")
	}
}
