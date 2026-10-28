package mfa

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestTOTPReplayAndSecretBoundary(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	m := NewMachine(WithClock(func() time.Time { return now }))
	state, _, err := m.Begin(State{}, Enrollment{ID: "e", TenantID: "t", AccountID: "a", Method: MethodTOTP, SecretRef: "vault://totp/1"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	state, _, _ = m.Activate(state, "e", "admin")
	secret := []byte("12345678901234567890")
	code := totpCode(secret, uint64(now.Unix()/30), TOTPParameters{Digits: 6, Period: 30, Algorithm: "SHA1", Skew: 1})
	provider := SecretProviderFunc(func(context.Context, string) ([]byte, error) { return append([]byte(nil), secret...), nil })
	state, _, err = m.VerifyTOTP(context.Background(), state, "e", code, provider)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = m.VerifyTOTP(context.Background(), state, "e", code, provider)
	if !errors.Is(err, ErrReplay) {
		t.Fatalf("expected replay, got %v", err)
	}
	if state.Enrollments[0].SecretRef != "vault://totp/1" {
		t.Fatal("secret reference changed")
	}
}
func TestWebAuthnSignCountCloneDetection(t *testing.T) {
	m := NewMachine()
	state, _, err := m.Begin(State{}, Enrollment{ID: "e", TenantID: "t", AccountID: "a", Method: MethodWebAuthn, CredentialID: "cred", PublicKeyRef: "vault://pub", RelyingParty: "example.com", SignCount: 2}, "a")
	if err != nil {
		t.Fatal(err)
	}
	state, _, _ = m.Activate(state, "e", "a")
	_, _, err = m.ApplyWebAuthnResult(state, "e", WebAuthnResult{CredentialID: "cred", RelyingParty: "example.com", SignCount: 2, UserVerified: true}, "a")
	if !errors.Is(err, ErrReplay) {
		t.Fatalf("expected replay, got %v", err)
	}
	state, _, err = m.ApplyWebAuthnResult(state, "e", WebAuthnResult{CredentialID: "cred", RelyingParty: "example.com", SignCount: 3, UserVerified: true}, "a")
	if err != nil || state.Enrollments[0].SignCount != 3 {
		t.Fatalf("state=%+v err=%v", state, err)
	}
}

type digestKeys map[string][]byte

func (d digestKeys) DigestKey(_ context.Context, id string) ([]byte, error) { return d[id], nil }
func TestRecoveryCodeSingleUse(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	set := RecoveryCodeSet{ID: "s", TenantID: "t", AccountID: "a", Codes: []RecoveryCode{{ID: "c", KeyID: "k", Digest: DigestRecoveryCode("code-1", key)}}}
	now := time.Now()
	next, id, err := ConsumeRecoveryCode(context.Background(), set, "code-1", digestKeys{"k": key}, now)
	if err != nil || id != "c" || next.Codes[0].UsedAt.IsZero() {
		t.Fatalf("next=%+v id=%s err=%v", next, id, err)
	}
	_, _, err = ConsumeRecoveryCode(context.Background(), next, "code-1", digestKeys{"k": key}, now)
	if err == nil {
		t.Fatal("expected one-time code rejection")
	}
}

func TestEnrollmentStatusLifecycle(t *testing.T) {
	m := NewMachine()
	state, _, err := m.Begin(State{}, Enrollment{ID: "e", TenantID: "t", AccountID: "a", Method: MethodTOTP, SecretRef: "secret", TOTP: TOTPParameters{Digits: 8, Period: 60, Algorithm: "SHA256", Skew: 2}}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = m.Activate(state, "e", "admin")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = m.SetStatus(state, "e", StatusSuspended, "admin")
	if err != nil || state.Enrollments[0].Status != StatusSuspended {
		t.Fatalf("state=%+v err=%v", state, err)
	}
	state, _, err = m.SetStatus(state, "e", StatusActive, "admin")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = m.SetStatus(state, "e", StatusRevoked, "admin")
	if err != nil || state.Enrollments[0].Status != StatusRevoked {
		t.Fatalf("state=%+v err=%v", state, err)
	}
}

func TestRecoveryCodeRevocation(t *testing.T) {
	set := RecoveryCodeSet{ID: "s", TenantID: "t", AccountID: "a"}
	next, err := RevokeRecoveryCodes(set, time.Now())
	if err != nil || next.RevokedAt.IsZero() || next.Version != 1 {
		t.Fatalf("next=%+v err=%v", next, err)
	}
	if _, err = RevokeRecoveryCodes(next, time.Now()); err == nil {
		t.Fatal("expected duplicate revoke failure")
	}
}
