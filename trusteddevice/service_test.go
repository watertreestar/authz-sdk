package trusteddevice

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/accountsystem"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/safewindow"
	"github.com/watertreestar/authz-sdk/ticket"
	"github.com/watertreestar/authz-sdk/transition"
)

type testStore struct {
	mu               sync.Mutex
	base             Snapshot
	proofs           map[string]safewindow.VerificationProof
	devices          map[string]Record
	now              time.Time
	fail, badReceipt bool
}

func (s *testStore) snapshot(q Query) Snapshot {
	v := s.base.Clone()
	v.Device = nil
	v.Proof = nil
	if q.TokenID == "" {
		v.Login = nil
	}
	if p, ok := s.proofs[q.ProofID]; ok {
		c := p.Clone()
		v.Proof = &c
	}
	if d, ok := s.devices[q.CredentialID]; ok {
		v.Device = &d
	}
	return v
}
func (s *testStore) Load(_ context.Context, q Query) (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshot(q), nil
}
func (s *testStore) List(_ context.Context, q ListQuery) (Page, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := Page{Snapshot: s.snapshot(Query{Owner: q.Owner, TokenID: q.TokenID})}
	for _, v := range s.devices {
		p.Devices = append(p.Devices, v)
	}
	return p, nil
}
func (s *testStore) Commit(_ context.Context, p Plan) (transition.CommitReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return transition.CommitReceipt{}, errors.New("unknown commit")
	}
	o, _ := OwnerOf(p.Access.Binding)
	q := Query{Owner: o, TokenID: p.Access.TokenID}
	if p.Before.Proof != nil {
		q.ProofID = p.Before.Proof.ID
	}
	if p.Before.Device != nil {
		q.CredentialID = p.Before.Device.Credential.ID
	}
	if err := p.Validate(s.snapshot(q), s.now); err != nil {
		return transition.CommitReceipt{}, err
	}
	if p.Before.Device == nil {
		if _, exists := s.devices[p.After.Device.Credential.ID]; exists {
			return transition.CommitReceipt{}, ErrConflict
		}
	}
	s.devices[p.After.Device.Credential.ID] = *p.After.Device
	if p.After.Proof != nil {
		s.proofs[p.After.Proof.ID] = p.After.Proof.Clone()
	}
	d, err := p.Digest()
	if s.badReceipt {
		d = "wrong"
	}
	return transition.CommitReceipt{OperationID: p.OperationID, Digest: d, CommittedAt: s.now}, err
}
func fixture(t *testing.T) (*Service, *testStore, EnrollRequest, Owner) {
	t.Helper()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	start := now.Add(-time.Hour)
	subject, err := accountsystem.SubjectID("user", "1001")
	if err != nil {
		t.Fatal(err)
	}
	b := loginstate.Binding{SchemaVersion: loginstate.SchemaVersion, Issuer: "issuer", TenantID: "tenant", SubjectType: "user", SubjectID: subject, AppID: "app", ClientID: "web", SessionID: "session", FamilyID: "family", AuthVersion: 1}
	o, _ := OwnerOf(b)
	a := loginstate.Access{Profile: loginstate.UserSessionProfile, Binding: b, TokenID: "access", IssuedAt: now.Add(-time.Minute), NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(10 * time.Minute), AuthenticatedAt: start, Methods: []string{"password"}, Assurance: 1, Audience: []string{"api"}}
	sec := loginstate.SecurityState{Scope: b.Scope(), AppID: b.AppID, ClientID: b.ClientID, AccountEnabled: true, ClientEnabled: true, AppEnabled: true, UserSessionAllowed: true, AuthVersion: 1, AccountVersion: 1, ClientPolicyVersion: 1}
	login := loginstate.Snapshot{Token: loginstate.TokenRecord{Access: a, Kind: "access_token", Version: 1}, Session: loginstate.SessionRoot{Binding: b, Version: 1, PlatformClass: "web", CreatedAt: start, LastSeenAt: now, AuthenticatedAt: start, ExpiresAt: now.Add(time.Hour), AbsoluteExpiresAt: now.Add(time.Hour)}, Family: loginstate.FamilyRoot{Binding: b, Version: 1, CreatedAt: start, ExpiresAt: now.Add(time.Hour)}, Security: sec, Policy: loginstate.Policy{SessionIdleTTL: 30 * time.Minute}}
	proof := safewindow.VerificationProof{ID: "proof", Version: 1, Binding: b, Scene: EnrollmentScene, PolicyVersion: 1, VerifiedAt: now.Add(-10 * time.Second), ExpiresAt: now.Add(time.Minute), Evidence: []authn.AuthenticationEvidence{{Method: authn.MethodTOTP, VerificationID: "verified-challenge", Assurance: 2, AuthenticatedAt: now.Add(-10 * time.Second)}}}
	s := &testStore{now: now, proofs: map[string]safewindow.VerificationProof{"proof": proof}, devices: map[string]Record{}, base: Snapshot{Policy: Policy{Scope: o.Scope, Version: 1, Enabled: true, TTL: 30 * 24 * time.Hour, ProofMaxAge: 2 * time.Minute, MinimumAssurance: 2, RequiredMethods: []authn.AuthMethod{authn.MethodTOTP}}, Security: sec, Login: &login}}
	v, err := New(Config{Issuer: b.Issuer, AppID: b.AppID, Store: s, Clock: func() time.Time { return s.now }})
	if err != nil {
		t.Fatal(err)
	}
	return v, s, EnrollRequest{Access: a, ProofID: "proof", DeviceID: "browser-random-id", Label: "Office laptop"}, o
}
func enroll(t *testing.T, s *Service, r EnrollRequest) ticket.Issued {
	t.Helper()
	c, err := s.Enroll(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestTrustIsPossessionBasedScopedAndSeparateFromLogin(t *testing.T) {
	v, s, r, o := fixture(t)
	c := enroll(t, v, r)
	d, err := v.Verify(context.Background(), o, c.Value)
	if err != nil || !d.Known || !d.Trusted || d.ID != r.DeviceID {
		t.Fatal(d, err)
	}
	if _, err = v.Verify(context.Background(), o, r.DeviceID); err == nil {
		t.Fatal("device ID treated as proof")
	}
	for _, change := range []func(*Owner){func(o *Owner) { o.Scope.TenantID = "other" }, func(o *Owner) { o.Scope.ClientID = "other" }, func(o *Owner) { o.Scope.AppID = "other" }, func(o *Owner) { o.Scope.Issuer = "other" }, func(o *Owner) { o.SubjectID, _ = accountsystem.SubjectID("admin", "1001") }} {
		other := o
		change(&other)
		if _, err = v.Verify(context.Background(), other, c.Value); err == nil {
			t.Fatal("cross-owner trust")
		}
	}
	s.base.Login.Session.Revoked = true
	if _, err = v.Verify(context.Background(), o, c.Value); err != nil {
		t.Fatal("trust incorrectly tied to original login", err)
	}
	if _, err = v.List(context.Background(), r.Access, "", 20); err == nil {
		t.Fatal("revoked login allowed management")
	}
	if r.Access.Assurance != 1 || r.Access.Methods[0] != "password" {
		t.Fatal("upgraded login evidence")
	}
}
func TestTrustedDeviceCurrentPolicyExpiryAndRevocation(t *testing.T) {
	for _, mode := range []string{"revoke", "expire", "account disabled", "auth version", "client policy", "policy digest", "disabled"} {
		t.Run(mode, func(t *testing.T) {
			v, s, r, o := fixture(t)
			c := enroll(t, v, r)
			switch mode {
			case "revoke":
				if err := v.Revoke(context.Background(), r.Access, c.ID); err != nil {
					t.Fatal(err)
				}
			case "expire":
				s.now = c.ExpiresAt
			case "account disabled":
				s.base.Security.AccountEnabled = false
			case "auth version":
				s.base.Security.AuthVersion++
			case "client policy":
				s.base.Security.ClientPolicyVersion++
			case "policy digest":
				s.base.Policy.TTL = time.Hour
			case "disabled":
				s.base.Policy.Enabled = false
			}
			if d, err := v.Verify(context.Background(), o, c.Value); err == nil || d.Trusted {
				t.Fatal("stale trust", d, err)
			}
		})
	}
}
func TestEnrollmentFreshProofAndAtomicConsumption(t *testing.T) {
	for _, mode := range []string{"wrong scene", "weak", "old evidence", "wrong binding", "consumed", "session revoked", "unconfirmed"} {
		t.Run(mode, func(t *testing.T) {
			v, s, r, _ := fixture(t)
			p := s.proofs[r.ProofID].Clone()
			switch mode {
			case "wrong scene":
				p.Scene = "withdraw"
			case "weak":
				p.Evidence[0].Assurance = 1
			case "old evidence":
				p.Evidence[0].AuthenticatedAt = s.now.Add(-3 * time.Minute)
			case "wrong binding":
				p.Binding.SessionID = "other"
			case "consumed":
				p.Consumed = true
			case "session revoked":
				s.base.Login.Session.Revoked = true
			case "unconfirmed":
				s.badReceipt = true
			}
			s.proofs[r.ProofID] = p
			if c, err := v.Enroll(context.Background(), r); err == nil || c.Value != "" {
				t.Fatal("invalid proof accepted")
			}
		})
	}
	v, s, r, _ := fixture(t)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := v.Enroll(context.Background(), r); err == nil {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 || len(s.devices) != 1 || !s.proofs[r.ProofID].Consumed {
		t.Fatal("enrollment proof replay", wins.Load())
	}
}
func TestDeviceListingDoesNotExposeCredentialOrProof(t *testing.T) {
	v, s, r, _ := fixture(t)
	c := enroll(t, v, r)
	list, err := v.List(context.Background(), r.Access, "", 20)
	if err != nil || len(list.Items) != 1 || !list.Items[0].Trusted {
		t.Fatal(list, err)
	}
	data, _ := json.Marshal(list)
	for _, secret := range []string{c.Value, s.devices[c.ID].Credential.Digest, r.ProofID} {
		if strings.Contains(string(data), secret) {
			t.Fatal("sensitive listing")
		}
	}
	if err = v.Revoke(context.Background(), r.Access, c.ID); err != nil {
		t.Fatal(err)
	}
	if err = v.Revoke(context.Background(), r.Access, c.ID); err != nil {
		t.Fatal("idempotent revoke", err)
	}
	if s.devices[c.ID].Credential.Version != 2 {
		t.Fatal("repeated revoke advanced version")
	}
	list, err = v.List(context.Background(), r.Access, "", 20)
	if err != nil || list.Items[0].Trusted || !list.Items[0].Revoked {
		t.Fatal(list, err)
	}
}
func TestEnrollmentCommitRechecksExpiryAndSecurity(t *testing.T) {
	v, s, r, _ := fixture(t)
	s.fail = true
	if c, err := v.Enroll(context.Background(), r); err == nil || c.Value != "" {
		t.Fatal("unknown commit published")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := v.Enroll(ctx, r); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
