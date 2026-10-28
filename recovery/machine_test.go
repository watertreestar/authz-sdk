package recovery

import (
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
	s, effects, _, err := m.Complete(s, "r", "a")
	if err != nil || s.Requests[0].Status != StatusCompleted || len(effects) != 3 {
		t.Fatalf("state=%+v effects=%+v err=%v", s, effects, err)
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
