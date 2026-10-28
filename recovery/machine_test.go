package recovery

import (
	"errors"
	"testing"
	"time"
)

func TestRecoveryApprovalAndEffects(t *testing.T) {
	now := time.Date(2026, 10, 28, 0, 0, 0, 0, time.UTC)
	m := NewMachine(WithClock(func() time.Time { return now }))
	s, _, err := m.Begin(State{}, Request{ID: "r", TenantID: "t", AccountID: "a", RequiredFactors: []string{"email", "recovery_code"}, RequireApproval: true, ExpiresAt: now.Add(time.Hour)}, "a")
	if err != nil {
		t.Fatal(err)
	}
	s, _, _ = m.VerifyFactor(s, "r", "email", "a")
	s, _, _ = m.VerifyFactor(s, "r", "recovery_code", "a")
	if s.Requests[0].Status != StatusVerified {
		t.Fatalf("%+v", s.Requests[0])
	}
	s, _, err = m.Approve(s, "r", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = m.Complete(s, "r", "a"); !errors.Is(err, ErrProofRequired) {
		t.Fatalf("expected proof required, got %v", err)
	}
	s, replaceEffects, _, err := m.PrepareCredentialReplacement(s, "r", "password", "a")
	if err != nil || s.Requests[0].Status != StatusReplacing || len(replaceEffects) != 1 || replaceEffects[0].Type != EffectReplaceCredential {
		t.Fatalf("state=%+v effects=%+v err=%v", s, replaceEffects, err)
	}
	s, effects, _, err := m.ConfirmCredentialReplacement(s, "r", CredentialReplacementProof{TenantID: "t", AccountID: "a", CredentialID: "pwd-2", CredentialKind: "password", PreviousVersion: 1, NewVersion: 2, CompletedAt: now}, "a")
	if err != nil || s.Requests[0].Status != StatusCompleted || len(effects) != 3 {
		t.Fatalf("state=%+v effects=%+v err=%v", s, effects, err)
	}
}

func TestRecoveryReplacementProofValidation(t *testing.T) {
	now := time.Date(2026, 10, 28, 0, 0, 0, 0, time.UTC)
	m := NewMachine(WithClock(func() time.Time { return now }))
	s, _, err := m.Begin(State{}, Request{ID: "r", TenantID: "t", AccountID: "a", RequiredFactors: []string{"email"}, ExpiresAt: now.Add(time.Hour)}, "a")
	if err != nil {
		t.Fatal(err)
	}
	s, _, err = m.VerifyFactor(s, "r", "email", "a")
	if err != nil {
		t.Fatal(err)
	}
	s, _, _, err = m.PrepareCredentialReplacement(s, "r", "password", "a")
	if err != nil {
		t.Fatal(err)
	}
	valid := CredentialReplacementProof{TenantID: "t", AccountID: "a", CredentialID: "pwd-2", CredentialKind: "password", PreviousVersion: 1, NewVersion: 2, CompletedAt: now}
	cases := []CredentialReplacementProof{
		{TenantID: "other", AccountID: "a", CredentialID: "pwd-2", CredentialKind: "password", PreviousVersion: 1, NewVersion: 2, CompletedAt: now},
		{TenantID: "t", AccountID: "other", CredentialID: "pwd-2", CredentialKind: "password", PreviousVersion: 1, NewVersion: 2, CompletedAt: now},
		{TenantID: "t", AccountID: "a", CredentialKind: "password", PreviousVersion: 1, NewVersion: 2, CompletedAt: now},
		{TenantID: "t", AccountID: "a", CredentialID: "pwd-2", CredentialKind: "password", PreviousVersion: 2, NewVersion: 2, CompletedAt: now},
		{TenantID: "t", AccountID: "a", CredentialID: "pwd-2", CredentialKind: "password", PreviousVersion: 1, NewVersion: 2, CompletedAt: now.Add(time.Second)},
	}
	for _, proof := range cases {
		if _, _, _, err = m.ConfirmCredentialReplacement(s, "r", proof, "a"); !errors.Is(err, ErrProofRequired) {
			t.Fatalf("expected proof rejection for %+v, got %v", proof, err)
		}
	}
	completed, _, _, err := m.ConfirmCredentialReplacement(s, "r", valid, "a")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = m.ConfirmCredentialReplacement(completed, "r", valid, "a"); !errors.Is(err, ErrProofRequired) {
		t.Fatalf("expected duplicate completion rejection, got %v", err)
	}
}

func TestRecoveryExpire(t *testing.T) {
	now := time.Date(2026, 10, 28, 0, 0, 0, 0, time.UTC)
	m := NewMachine(WithClock(func() time.Time { return now }))
	s, _, err := m.Begin(State{}, Request{ID: "r", TenantID: "t", AccountID: "a", RequiredFactors: []string{"email"}, ExpiresAt: now.Add(time.Minute)}, "a")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	s, _, err = m.Expire(s, "r", "a")
	if err != nil || s.Requests[0].Status != StatusExpired {
		t.Fatalf("state=%+v err=%v", s, err)
	}
}

func TestRecoveryCancel(t *testing.T) {
	now := time.Now()
	m := NewMachine(WithClock(func() time.Time { return now }))
	s, _, err := m.Begin(State{}, Request{ID: "r", TenantID: "t", AccountID: "a", RequiredFactors: []string{"email"}, ExpiresAt: now.Add(time.Hour)}, "a")
	if err != nil {
		t.Fatal(err)
	}
	s, _, err = m.Cancel(s, "r", "a")
	if err != nil || s.Requests[0].Status != StatusCancelled {
		t.Fatalf("state=%+v err=%v", s, err)
	}
	if _, _, err = m.Cancel(s, "r", "a"); err == nil {
		t.Fatal("expected duplicate cancel failure")
	}
}
