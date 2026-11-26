package embedded

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/oauthflow"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/ticket"
	"github.com/watertreestar/authz-sdk/transition"
)

// This locked test adapter models the mandatory transaction, not production storage.
type testStore struct {
	mu               sync.Mutex
	app              Application
	launches         map[string]Launch
	grants           map[string]Grant
	now              time.Time
	fail, badReceipt bool
	loads, commits   int
}

func (s *testStore) snapshot(q Query) Snapshot {
	v := Snapshot{Application: s.app.Clone()}
	if q.GrantID != "" {
		if g, ok := s.grants[q.GrantID]; ok {
			c := g.Clone()
			v.Grant = &c
			q.LaunchID = g.LaunchID
		}
	}
	if q.LaunchID != "" {
		if l, ok := s.launches[q.LaunchID]; ok {
			c := l.Clone()
			v.Launch = &c
		}
	}
	return v
}
func (s *testStore) Load(_ context.Context, q Query) (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loads++
	return s.snapshot(q), nil
}
func (s *testStore) Commit(_ context.Context, p Plan) (transition.CommitReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return transition.CommitReceipt{}, errors.New("commit unknown")
	}
	q := Query{}
	if p.Before.Launch != nil {
		q.LaunchID = p.Before.Launch.Code.ID
	}
	if p.Before.Grant != nil {
		q.GrantID = p.Before.Grant.Credential.ID
	}
	if err := p.Validate(s.snapshot(q), s.now); err != nil {
		return transition.CommitReceipt{}, err
	}
	if p.Before.Launch == nil {
		if _, exists := s.launches[p.After.Launch.Code.ID]; exists {
			return transition.CommitReceipt{}, ErrConflict
		}
	}
	if p.Before.Grant == nil && p.After.Grant != nil {
		if _, exists := s.grants[p.After.Grant.Credential.ID]; exists {
			return transition.CommitReceipt{}, ErrConflict
		}
	}
	if p.After.Launch != nil {
		s.launches[p.After.Launch.Code.ID] = p.After.Launch.Clone()
	}
	if p.After.Grant != nil {
		s.grants[p.After.Grant.Credential.ID] = p.After.Grant.Clone()
	}
	s.commits++
	d, err := p.Digest()
	if s.badReceipt {
		d = "wrong"
	}
	return transition.CommitReceipt{OperationID: p.OperationID, Digest: d, CommittedAt: s.now}, err
}

type fixture struct {
	service   *Service
	store     *testStore
	input     oauthflow.ClientAuthenticationInput
	request   IssueRequest
	handshake Handshake
}

func setup(t *testing.T) fixture {
	t.Helper()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	scope := ticket.Scope{Issuer: "issuer", TenantID: "tenant", AppID: "reports", ClientID: "partner"}
	target := resource.Resource{TenantID: "tenant", AppID: "reports", Kind: "report", ID: "42"}
	s := &testStore{now: now, launches: map[string]Launch{}, grants: map[string]Grant{}, app: Application{Scope: scope, Version: 1, Enabled: true, ExpiresAt: now.Add(24 * time.Hour), Origin: "https://reports.example", Audience: "reports-api", ParentOrigins: []string{"https://partner.example"}, Allowed: []Capability{{"report.read", target}}, CodeTTL: time.Minute, GrantTTL: 10 * time.Minute, Client: oauthflow.ClientDefinition{ID: "partner", TenantID: "tenant", AppID: "reports", Version: 1, Type: oauthflow.ClientConfidential, Status: oauthflow.ClientActive, AuthenticationMethods: []oauthflow.ClientAuthenticationMethod{oauthflow.AuthMethodClientSecretBasic}, AllowedScopes: []string{"report.read"}, AllowedAudiences: []string{"reports-api"}}}}
	clients := oauthflow.ClientAuthenticationVerifierFunc(func(_ context.Context, c oauthflow.ClientDefinition, in oauthflow.ClientAuthenticationInput) (oauthflow.ClientAuthenticationEvidence, error) {
		if in.Credential != "server-secret" {
			return oauthflow.ClientAuthenticationEvidence{}, ErrDenied
		}
		return oauthflow.ClientAuthenticationEvidence{ClientID: c.ID, Method: in.Method, VerificationID: "checked-client-proof", VerifiedAt: s.now}, nil
	})
	v, err := New(Config{Issuer: scope.Issuer, AppID: scope.AppID, Origin: s.app.Origin, Store: s, Clients: clients, Clock: func() time.Time { return s.now }})
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandshake()
	if err != nil {
		t.Fatal(err)
	}
	r := IssueRequest{TenantID: scope.TenantID, ClientID: scope.ClientID, ParentOrigin: s.app.ParentOrigins[0], FrameID: h.FrameID, CodeChallenge: h.Challenge, Capabilities: []Capability{{"report.read", target}}}
	return fixture{v, s, oauthflow.ClientAuthenticationInput{Method: oauthflow.AuthMethodClientSecretBasic, Credential: "server-secret"}, r, h}
}
func (f fixture) exchange(c ticket.Issued) ExchangeRequest {
	return ExchangeRequest{Code: c.Value, Verifier: f.handshake.Verifier, FrameID: f.handshake.FrameID, ParentOrigin: f.request.ParentOrigin, Origin: f.store.app.Origin}
}
func (f fixture) issue(t *testing.T) ticket.Issued {
	t.Helper()
	c, e := f.service.Issue(context.Background(), f.input, f.request)
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func (f fixture) grant(t *testing.T) (ticket.Issued, ticket.Issued) {
	t.Helper()
	c := f.issue(t)
	g, e := f.service.Exchange(context.Background(), f.exchange(c))
	if e != nil {
		t.Fatal(e)
	}
	return c, g
}
func (f fixture) check(g ticket.Issued) error {
	_, e := f.service.Check(context.Background(), g.Value, "report.read", f.request.Capabilities[0].Resource)
	return e
}

func TestApplicationQualificationAndScope(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*fixture)
	}{
		{"disabled", func(f *fixture) { f.store.app.Enabled = false }},
		{"expired", func(f *fixture) { f.store.app.ExpiresAt = f.store.now }},
		{"public client", func(f *fixture) { f.store.app.Client.Type = oauthflow.ClientPublic }},
		{"wrong client secret", func(f *fixture) { f.input.Credential = "browser-id" }},
		{"tenant", func(f *fixture) { f.request.TenantID = "other" }},
		{"client", func(f *fixture) { f.request.ClientID = "other" }},
		{"origin", func(f *fixture) { f.request.ParentOrigin = "https://evil.example" }},
		{"permission", func(f *fixture) { f.request.Capabilities[0].Permission = "report.delete" }},
		{"resource", func(f *fixture) { f.request.Capabilities[0].Resource.ID = "43" }},
		{"wildcard", func(f *fixture) { f.request.Capabilities[0].Resource.ID = "*" }},
		{"attributes", func(f *fixture) { f.request.Capabilities[0].Resource.Attributes = map[string]any{} }},
		{"lifetime", func(f *fixture) { f.request.GrantTTL = time.Hour }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			tc.mutate(&f)
			out, err := f.service.Issue(context.Background(), f.input, f.request)
			if err == nil || out.Value != "" || f.store.commits != 0 {
				t.Fatal("unauthorized issuance", err)
			}
		})
	}
}
func TestHandshakeRejectsSubstitutionAndConcurrentRedemption(t *testing.T) {
	f := setup(t)
	c := f.issue(t)
	for _, change := range []func(*ExchangeRequest){func(r *ExchangeRequest) { r.Origin = "https://evil.example" }, func(r *ExchangeRequest) { r.ParentOrigin = "https://evil.example" }, func(r *ExchangeRequest) { r.FrameID = "other" }, func(r *ExchangeRequest) { h, _ := NewHandshake(); r.Verifier = h.Verifier }, func(r *ExchangeRequest) { r.Code = r.Code[:len(r.Code)-1] + "!" }} {
		r := f.exchange(c)
		change(&r)
		if g, err := f.service.Exchange(context.Background(), r); err == nil || g.Value != "" {
			t.Fatal("substitution accepted")
		}
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 24 {
		wg.Go(func() {
			if _, err := f.service.Exchange(context.Background(), f.exchange(c)); err == nil {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 || len(f.store.grants) != 1 {
		t.Fatalf("wins=%d grants=%d", wins.Load(), len(f.store.grants))
	}
}
func TestEveryRequestRechecksPolicyAndRevocation(t *testing.T) {
	for _, mode := range []string{"launch revocation", "grant revocation", "app disabled", "policy changed", "client disabled", "grant expired", "app expired"} {
		t.Run(mode, func(t *testing.T) {
			f := setup(t)
			c, g := f.grant(t)
			if err := f.check(g); err != nil {
				t.Fatal(err)
			}
			loads := f.store.loads
			switch mode {
			case "launch revocation":
				if err := f.service.Revoke(context.Background(), f.input, f.store.app.Scope, c.ID, false); err != nil {
					t.Fatal(err)
				}
			case "grant revocation":
				if err := f.service.Revoke(context.Background(), f.input, f.store.app.Scope, g.ID, true); err != nil {
					t.Fatal(err)
				}
			case "app disabled":
				f.store.app.Enabled = false
			case "policy changed":
				f.store.app.Allowed = append(f.store.app.Allowed, Capability{"report.read", resource.Resource{TenantID: "tenant", AppID: "reports", Kind: "report", ID: "43"}})
			case "client disabled":
				f.store.app.Client.Status = "disabled"
			case "grant expired":
				f.store.now = g.ExpiresAt
			case "app expired":
				f.store.now = f.store.app.ExpiresAt
			}
			if err := f.check(g); err == nil {
				t.Fatal("stale authorization accepted")
			}
			if f.store.loads <= loads {
				t.Fatal("did not reload")
			}
		})
	}
}
func TestCodeExpiryDoesNotExpireRedeemedGrantAndCannotWiden(t *testing.T) {
	f := setup(t)
	c, g := f.grant(t)
	f.store.now = c.ExpiresAt
	if err := f.check(g); err != nil {
		t.Fatal("launch expiry expired grant", err)
	}
	if _, err := f.service.Exchange(context.Background(), f.exchange(c)); err == nil {
		t.Fatal("replayed code")
	}
	target := f.request.Capabilities[0].Resource
	if _, err := f.service.Check(context.Background(), g.Value, "report.delete", target); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	target.ID = "43"
	if _, err := f.service.Check(context.Background(), g.Value, "report.read", target); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	target = f.request.Capabilities[0].Resource
	target.TenantID = "other"
	if _, err := f.service.Check(context.Background(), g.Value, "report.read", target); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	f2 := setup(t)
	c2 := f2.issue(t)
	f2.store.now = c2.ExpiresAt
	if _, err := f2.service.Exchange(context.Background(), f2.exchange(c2)); err == nil {
		t.Fatal("expired launch")
	}
}
func TestCommitFailureDoesNotPublishGrant(t *testing.T) {
	for _, bad := range []bool{false, true} {
		f := setup(t)
		c := f.issue(t)
		f.store.fail = !bad
		f.store.badReceipt = bad
		g, err := f.service.Exchange(context.Background(), f.exchange(c))
		if err == nil || g.Value != "" {
			t.Fatal("published unconfirmed secret")
		}
	}
}
func TestEmbedRecordsAndEventsContainNoSecrets(t *testing.T) {
	f := setup(t)
	c, g := f.grant(t)
	for _, v := range []any{f.store.launches, f.store.grants, f.store.app} {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{c.Value, g.Value, f.handshake.Verifier, f.input.Credential} {
			if strings.Contains(string(b), secret) {
				t.Fatal("secret persisted")
			}
		}
	}
}
