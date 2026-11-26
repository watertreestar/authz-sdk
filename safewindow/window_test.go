package safewindow

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/accountsystem"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
)

func fixture(t *testing.T) (Snapshot, loginstate.Access, VerificationProof, time.Time) {
	t.Helper()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	id, err := accountsystem.SubjectID("user", "1001")
	if err != nil {
		t.Fatal(err)
	}
	b := loginstate.Binding{SchemaVersion: loginstate.SchemaVersion, Issuer: "https://issuer.example", TenantID: "tenant", SubjectType: "user", SubjectID: id, AppID: "bank", ClientID: "web", SessionID: "session", FamilyID: "family", AuthVersion: 1}
	start := now.Add(-time.Hour)
	a := loginstate.Access{Profile: loginstate.UserSessionProfile, Binding: b, TokenID: "access-1", IssuedAt: now.Add(-time.Minute), NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(5 * time.Minute), AuthenticatedAt: start, Methods: []string{"password"}, Assurance: 1, Scopes: []string{"withdraw"}, Audience: []string{"api"}}
	s := Snapshot{State: State{Binding: b}, Policy: Policy{Issuer: b.Issuer, TenantID: b.TenantID, AppID: b.AppID, ClientID: b.ClientID, Scene: "withdraw", Version: 1, Enabled: true, WindowTTL: 15 * time.Minute, ProofMaxAge: 2 * time.Minute, MinimumAssurance: 2, RequiredMethods: []authn.AuthMethod{authn.MethodTOTP}}, Login: loginstate.Snapshot{
		Token:    loginstate.TokenRecord{Access: a.Clone(), Kind: "access_token", Version: 1},
		Session:  loginstate.SessionRoot{Binding: b, Version: 1, PlatformClass: "web", CreatedAt: start, LastSeenAt: now, AuthenticatedAt: start, ExpiresAt: now.Add(2 * time.Hour), AbsoluteExpiresAt: now.Add(2 * time.Hour)},
		Family:   loginstate.FamilyRoot{Binding: b, Version: 1, CreatedAt: start, ExpiresAt: now.Add(2 * time.Hour)},
		Security: loginstate.SecurityState{Scope: b.Scope(), AppID: b.AppID, ClientID: b.ClientID, AccountEnabled: true, ClientEnabled: true, AppEnabled: true, UserSessionAllowed: true, AuthVersion: 1, AccountVersion: 1, ClientPolicyVersion: 1},
		Policy:   loginstate.Policy{SessionIdleTTL: 30 * time.Minute},
	}}
	proof := VerificationProof{ID: "proof-1", Version: 1, Binding: b, Scene: "withdraw", PolicyVersion: 1, VerifiedAt: now.Add(-10 * time.Second), ExpiresAt: now.Add(time.Minute), Evidence: []authn.AuthenticationEvidence{{Method: authn.MethodTOTP, VerificationID: "consumed-challenge", Assurance: 2, AuthenticatedAt: now.Add(-10 * time.Second)}}}
	return s, a, proof, now
}

func advanceAccess(s Snapshot, a loginstate.Access, now time.Time) (Snapshot, loginstate.Access) {
	a = a.Clone()
	a.TokenID = "access-new"
	a.IssuedAt = now
	a.NotBefore = now
	a.ExpiresAt = now.Add(5 * time.Minute)
	s.Login.Token.Access = a.Clone()
	s.Login.Token.Version++
	return s, a
}

func TestSafeWindowFixedLifetimeSurvivesRefreshWithoutGlobalUpgrade(t *testing.T) {
	s, a, proof, now := fixture(t)
	before := s
	tr, err := OpenSafe(s, a, proof, now)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(s, before) || proof.Consumed || tr.ExpectedStateVersion != 0 || tr.ExpectedProofVersion != 1 || !tr.Proof.Consumed || tr.Proof.Version != 2 || !tr.AuditEvents[0].Valid() {
		t.Fatal("invalid transition", tr)
	}
	if _, err := CheckSafe(s, a, now); !errors.Is(err, authn.ErrStepUpRequired) {
		t.Fatal("uncommitted state was opened", err)
	}
	s.State = tr.State // host commit is simulated; transaction contract has separate tests
	e, err := CheckSafe(s, a, now)
	if err != nil || !e.ExpiresAt.Equal(proof.Evidence[0].AuthenticatedAt.Add(15*time.Minute)) {
		t.Fatal(e, err)
	}
	later := now.Add(10 * time.Minute)
	s, a = advanceAccess(s, a, later)
	again, err := CheckSafe(s, a, later)
	if err != nil || !again.ExpiresAt.Equal(e.ExpiresAt) || a.Assurance != 1 || !a.AuthenticatedAt.Equal(before.Login.Session.AuthenticatedAt) {
		t.Fatal("refresh renewed safe window or global MFA", again, err)
	}
	s, a = advanceAccess(s, a, e.ExpiresAt)
	if _, err := CheckSafe(s, a, e.ExpiresAt); !errors.Is(err, ErrRequired) {
		t.Fatal("expiry is not exclusive", err)
	}
}

func TestSafeScenesCloseAndProofReplay(t *testing.T) {
	s, a, proof, now := fixture(t)
	tr, err := OpenSafe(s, a, proof, now)
	if err != nil {
		t.Fatal(err)
	}
	s.State = tr.State
	if _, err := OpenSafe(s, a, *tr.Proof, now); !errors.Is(err, ErrProofReplay) {
		t.Fatal(err)
	}
	if _, err := OpenSafe(s, a, proof, now); !errors.Is(err, ErrProofReplay) {
		t.Fatal("reissued proof ID accepted", err)
	}
	s.Policy.Scene = "password-change"
	if _, err := CheckSafe(s, a, now); !errors.Is(err, ErrRequired) {
		t.Fatal("cross-scene reuse", err)
	}
	if _, err := OpenSafe(s, a, proof, now); !errors.Is(err, ErrProofInvalid) {
		t.Fatal("proof used in different scene", err)
	}
	proof = proof.Clone()
	proof.Scene = s.Policy.Scene
	proof.ID = "proof-2"
	tr, err = OpenSafe(s, a, proof, now)
	if err != nil {
		t.Fatal(err)
	}
	s.State = tr.State
	closed, err := CloseSafe(s, a, now)
	if err != nil || len(closed.AuditEvents) != 1 {
		t.Fatal(err)
	}
	s.State = closed.State
	if _, err := CheckSafe(s, a, now); !errors.Is(err, ErrRequired) {
		t.Fatal(err)
	}
	noop, err := CloseSafe(s, a, now)
	if err != nil || noop.State.Version != s.State.Version || len(noop.AuditEvents) != 0 {
		t.Fatal("close was not idempotent", err)
	}
	s.Policy.Scene = "withdraw"
	if _, err := CheckSafe(s, a, now); err != nil {
		t.Fatal("closing one scene closed another", err)
	}
	clone := tr.Clone()
	clone.Access.Scopes[0] = "changed"
	clone.Proof.Evidence[0].Assurance = 99
	clone.State.Windows[0].Closed = true
	clone.AuditEvents[0].Details["scene"] = "changed"
	if tr.Access.Scopes[0] == "changed" || tr.Proof.Evidence[0].Assurance == 99 || tr.State.Windows[0].Closed || tr.AuditEvents[0].Details["scene"] == "changed" {
		t.Fatal("transition copy aliases")
	}
}

func TestSafeProofRequiresFreshRealEvidenceAndExactBinding(t *testing.T) {
	s, a, proof, now := fixture(t)
	for _, edit := range []func(*VerificationProof){
		func(p *VerificationProof) { p.Scene = "other" },
		func(p *VerificationProof) { p.Binding.SessionID = "other" },
		func(p *VerificationProof) { p.Binding.SubjectID, _ = accountsystem.SubjectID("admin", "1001") },
		func(p *VerificationProof) { p.Binding.TenantID = "other" },
		func(p *VerificationProof) { p.PolicyVersion++ },
		func(p *VerificationProof) { p.Evidence = nil },
		func(p *VerificationProof) { p.Evidence[0].Assurance = 1 },
		func(p *VerificationProof) { p.Evidence[0].Method = authn.MethodPassword },
		func(p *VerificationProof) { p.Evidence[0].VerificationID = "" },
		func(p *VerificationProof) { p.Evidence[0].AuthenticatedAt = now.Add(-2 * time.Minute) },
		func(p *VerificationProof) { p.Evidence[0].AuthenticatedAt = now.Add(time.Second) },
		func(p *VerificationProof) { p.ExpiresAt = now },
	} {
		bad := proof.Clone()
		edit(&bad)
		if _, err := OpenSafe(s, a, bad, now); err == nil {
			t.Fatal("invalid proof accepted", bad)
		}
	}
	s.Policy.Enabled = false
	if _, err := OpenSafe(s, a, proof, now); !errors.Is(err, ErrDisabled) {
		t.Fatal(err)
	}
}

func TestSafeWindowDoesNotBypassCurrentLoginOrPolicy(t *testing.T) {
	s, a, proof, now := fixture(t)
	tr, err := OpenSafe(s, a, proof, now)
	if err != nil {
		t.Fatal(err)
	}
	s.State = tr.State
	for _, edit := range []func(*Snapshot){
		func(s *Snapshot) { s.Login.Session.Revoked = true },
		func(s *Snapshot) { s.Login.Family.Revoked = true },
		func(s *Snapshot) { s.Login.Token.Revoked = true },
		func(s *Snapshot) { s.Login.Security.AccountEnabled = false },
		func(s *Snapshot) { s.Login.Security.ClientEnabled = false },
		func(s *Snapshot) { s.Login.Security.AuthVersion++ },
		func(s *Snapshot) { s.Login.Session.LastSeenAt = now.Add(-30 * time.Minute) },
		func(s *Snapshot) { s.Policy.Version++ },
		func(s *Snapshot) { s.Policy.Enabled = false },
		func(s *Snapshot) { s.State.Binding.SessionID = "other" },
		func(s *Snapshot) { s.Policy.AppID = "other" },
		func(s *Snapshot) { s.State.Windows = append(s.State.Windows, s.State.Windows[0]) },
		func(s *Snapshot) { s.State.Windows[0].ExpiresAt = now.Add(24 * time.Hour) },
	} {
		bad := s
		bad.State = s.State.Clone()
		edit(&bad)
		if _, err := CheckSafe(bad, a, now); err == nil {
			t.Fatal("inactive/corrupt window accepted")
		}
	}
}
