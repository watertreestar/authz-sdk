package example_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"
	"time"

	"authz-sdk/authn"
	"authz-sdk/authn/lifetime"
	sessionstate "authz-sdk/authn/session"
	"authz-sdk/mfa"
	"authz-sdk/recovery"
)

func TestSessionMFAApplicationPolicyAndStepUp(t *testing.T) {
	now := time.Date(2026, 10, 31, 8, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	machine := sessionstate.NewMachine(clock)
	principal := authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "tenant-1"}
	state, _, err := machine.Create(sessionstate.State{}, sessionstate.Record{
		ID: "session-1", Principal: principal, TenantID: "tenant-1", AppID: "admin-web", Kind: "browser",
		Evidence:  []authn.AuthenticationEvidence{{Method: authn.MethodSession, Assurance: 1, AuthenticatedAt: now.Add(-5 * time.Minute)}},
		ExpiresAt: now.Add(time.Hour), AuthenticatedAt: now.Add(-5 * time.Minute),
		ScopeUnrestricted: false, Scopes: []string{"admin:read"}, AudienceUnrestricted: false, Audience: []string{"admin-api"},
	}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	sessionAuth, _ := authn.NewSessionAuthenticator(sessionstate.SnapshotStore{State: state}, authn.WithSessionClock(clock))
	proofVerifier := authn.ProofVerifierFunc(func(_ context.Context, method authn.AuthMethod, request authn.AuthRequest, credential authn.Credential) (authn.VerifiedProof, error) {
		if method != authn.MethodTOTP || credential.Value != "consumed-totp-proof" {
			return authn.VerifiedProof{}, authn.ErrInvalidCredentials
		}
		return authn.VerifiedProof{
			Principal: principal, CredentialID: "totp-1", Provider: "internal", AppID: request.AppID,
			VerificationID: "totp-attempt-1", AuthenticatedAt: now, VerifiedAt: now, Assurance: 2,
		}, nil
	})
	totpAuth, _ := authn.NewTOTPAuthenticator(proofVerifier, authn.WithProofClock(clock))
	policyMachine := authn.NewApplicationPolicyMachine(clock)
	policyState, _, err := policyMachine.Put(authn.ApplicationPolicyState{}, authn.ApplicationAuthPolicy{
		TenantID: "tenant-1", AppID: "admin-web", Mode: authn.ModeAll,
		Methods: []authn.AuthMethodPolicy{
			{Method: authn.MethodSession, Enabled: true, Required: true, MinimumAssurance: 1},
			{Method: authn.MethodTOTP, Enabled: true, Required: true, MinimumAssurance: 2, MaximumAge: 2 * time.Minute},
		},
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	policy, _ := policyState.Find("tenant-1", "admin-web")
	manager, _ := authn.NewManagerWithOptions(authn.ModeFirst, []authn.Authenticator{sessionAuth, totpAuth}, authn.WithManagerClock(clock))
	request := authn.AuthRequest{
		TenantID: "tenant-1", AppID: "admin-web", ExpectedAudience: "admin-api", ApplicationPolicy: &policy,
		Credentials: []authn.Credential{{Kind: authn.CredentialSession, Value: "session-1"}, {Kind: authn.CredentialTOTP, Value: "consumed-totp-proof"}},
	}
	result := manager.Authenticate(context.Background(), request)
	if result.Status != authn.AuthAuthenticated || result.SecurityContext.EffectiveAssurance() != 2 {
		t.Fatalf("MFA policy authentication=%#v err=%v", result, result.Err)
	}
	if err := authn.EvaluateStepUp(result.SecurityContext, authn.StepUpRequirement{MinimumAssurance: 2, RequiredMethods: []authn.AuthMethod{authn.MethodSession, authn.MethodTOTP}, MaximumAge: 10 * time.Minute}, now); err != nil {
		t.Fatalf("fresh MFA did not satisfy step-up: %v", err)
	}
	missingProof := request
	missingProof.Credentials = missingProof.Credentials[:1]
	if rejected := manager.Authenticate(context.Background(), missingProof); rejected.Status != authn.AuthRejected {
		t.Fatalf("required MFA was bypassed: %#v", rejected)
	}
	invalidProof := request
	invalidProof.Credentials[1].Value = "invalid"
	if rejected := manager.Authenticate(context.Background(), invalidProof); rejected.Status != authn.AuthRejected {
		t.Fatalf("invalid MFA downgraded to session: %#v", rejected)
	}

	currentVersion := int64(7)
	activeSessions := 2
	security, err := authn.EvaluateSession(authn.SessionEvaluationInput{
		Session: authn.Session{ID: "session-1", Principal: principal, TenantID: "tenant-1", AppID: "admin-web", Kind: "browser", CreatedAt: now.Add(-time.Hour), LastSeenAt: now.Add(-time.Minute), AuthenticatedAt: now.Add(-5 * time.Minute), ExpiresAt: now.Add(time.Hour), AuthVersion: 7},
		Policy:  lifetime.ResolvedPolicy{SessionAbsoluteTTL: 2 * time.Hour, SessionIdleTTL: 15 * time.Minute, SlidingExpiration: true, MaxActiveSessions: 1},
		Now:     now, CurrentAuthVersion: &currentVersion, ActiveSessions: &activeSessions,
	})
	if !errors.Is(err, authn.ErrSessionLimitExceeded) || len(security.SessionEffects) != 1 || security.SessionEffects[0].Type != authn.SessionEffectRevokeExcess {
		t.Fatalf("session limit security=%#v err=%v", security, err)
	}
	state, _, err = machine.Create(state, sessionstate.Record{ID: "session-old", Principal: principal, TenantID: "tenant-1", AppID: "admin-web", Kind: "browser", LastSeenAt: now.Add(-30 * time.Minute), ExpiresAt: now.Add(time.Hour)}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = machine.ApplyEffects(state, security.SessionEffects, "session-policy")
	if err != nil {
		t.Fatal(err)
	}
	old, _ := state.Find("session-old")
	if old.Status != sessionstate.StatusRevoked {
		t.Fatalf("oldest session not revoked: %#v", old)
	}
}

func TestMFAEnrollmentReplayRecoveryCodesAndAccountRecovery(t *testing.T) {
	now := time.Date(2026, 10, 31, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	machine := mfa.NewMachine(mfa.WithClock(clock))
	secret := []byte("12345678901234567890")
	secrets := mfa.SecretProviderFunc(func(_ context.Context, ref string) ([]byte, error) {
		if ref != "totp-secret-ref" {
			return nil, errors.New("secret not found")
		}
		return append([]byte(nil), secret...), nil
	})
	state, _, err := machine.Begin(mfa.State{}, mfa.Enrollment{ID: "totp-1", TenantID: "tenant-1", AccountID: "alice", Method: mfa.MethodTOTP, SecretRef: "totp-secret-ref"}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	code := exampleTOTP(secret, now)
	state, _, err = machine.ActivateTOTP(context.Background(), state, "totp-1", code, secrets, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := machine.VerifyTOTP(context.Background(), state, "totp-1", code, secrets); !errors.Is(err, mfa.ErrReplay) {
		t.Fatalf("TOTP replay accepted: %v", err)
	}
	now = now.Add(30 * time.Second)
	state, _, err = machine.VerifyTOTP(context.Background(), state, "totp-1", exampleTOTP(secret, now), secrets)
	if err != nil {
		t.Fatal(err)
	}

	state, _, err = machine.Begin(state, mfa.Enrollment{ID: "passkey-1", TenantID: "tenant-1", AccountID: "alice", Method: mfa.MethodWebAuthn, RelyingParty: "app.example", ChallengeID: "challenge-1"}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = machine.ActivateWebAuthn(state, "passkey-1", mfa.RegistrationResult{
		CredentialID: "credential-1", PublicKeyRef: "public-key-1", RelyingParty: "app.example", ChallengeID: "challenge-1", SignCount: 10, UserVerified: true,
		Attestation: mfa.AttestationEvidence{Verified: true, Format: "packed", TrustAnchorID: "root-1", VerificationID: "registration-1", VerifiedAt: now},
	}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = machine.ApplyWebAuthnResult(state, "passkey-1", mfa.WebAuthnResult{CredentialID: "credential-1", RelyingParty: "app.example", SignCount: 11, UserVerified: true}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := machine.ApplyWebAuthnResult(state, "passkey-1", mfa.WebAuthnResult{CredentialID: "credential-1", RelyingParty: "app.example", SignCount: 11, UserVerified: true}, "alice"); !errors.Is(err, mfa.ErrReplay) {
		t.Fatalf("cloned passkey counter accepted: %v", err)
	}

	digestKey := []byte("recovery digest key with at least 32 bytes")
	codes := mfa.RecoveryCodeSet{ID: "codes-1", TenantID: "tenant-1", AccountID: "alice", Version: 1, Codes: []mfa.RecoveryCode{{ID: "code-1", KeyID: "digest-1", Digest: mfa.DigestRecoveryCode("one-time-code", digestKey)}}}
	keys := recoveryCodeKeys{key: digestKey}
	codes, usedID, err := mfa.ConsumeRecoveryCode(context.Background(), codes, "one-time-code", keys, now)
	if err != nil || usedID != "code-1" {
		t.Fatalf("recovery code id=%q err=%v", usedID, err)
	}
	if _, _, err := mfa.ConsumeRecoveryCode(context.Background(), codes, "one-time-code", keys, now); err == nil {
		t.Fatal("recovery code replay accepted")
	}

	recoveryMachine := recovery.NewMachine(recovery.WithClock(clock))
	recoveryState, _, err := recoveryMachine.Begin(recovery.State{}, recovery.Request{ID: "recovery-1", TenantID: "tenant-1", AccountID: "alice", RequiredFactors: []string{"email", "recovery_code"}, RequireApproval: true, ExpiresAt: now.Add(time.Hour)}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	recoveryState, _, err = recoveryMachine.VerifyFactor(recoveryState, "recovery-1", "email", "alice")
	if err != nil {
		t.Fatal(err)
	}
	recoveryState, _, err = recoveryMachine.VerifyFactor(recoveryState, "recovery-1", "recovery_code", "alice")
	if err != nil {
		t.Fatal(err)
	}
	recoveryState, _, err = recoveryMachine.Approve(recoveryState, "recovery-1", "security-admin")
	if err != nil {
		t.Fatal(err)
	}
	recoveryState, replacement, _, err := recoveryMachine.PrepareCredentialReplacement(recoveryState, "recovery-1", "password", "security-admin")
	if err != nil || len(replacement) != 1 || replacement[0].Type != recovery.EffectReplaceCredential {
		t.Fatalf("replacement effects=%#v err=%v", replacement, err)
	}
	if _, _, _, err := recoveryMachine.ConfirmCredentialReplacement(recoveryState, "recovery-1", recovery.CredentialReplacementProof{}, "security-admin"); !errors.Is(err, recovery.ErrProofRequired) {
		t.Fatalf("missing replacement proof accepted: %v", err)
	}
	recoveryState, effects, _, err := recoveryMachine.ConfirmCredentialReplacement(recoveryState, "recovery-1", recovery.CredentialReplacementProof{
		TenantID: "tenant-1", AccountID: "alice", CredentialID: "password-2", CredentialKind: "password", PreviousVersion: 1, NewVersion: 2, CompletedAt: now,
	}, "security-admin")
	if err != nil || recoveryState.Requests[0].Status != recovery.StatusCompleted || len(effects) != 3 {
		t.Fatalf("recovery state=%#v effects=%#v err=%v", recoveryState, effects, err)
	}
}

type recoveryCodeKeys struct{ key []byte }

func (k recoveryCodeKeys) DigestKey(_ context.Context, id string) ([]byte, error) {
	if id != "digest-1" {
		return nil, errors.New("key not found")
	}
	return append([]byte(nil), k.key...), nil
}

func exampleTOTP(secret []byte, at time.Time) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(at.Unix()/30))
	mac := hmac.New(sha1.New, secret)
	_, _ = mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := (uint32(sum[offset])&0x7f)<<24 | uint32(sum[offset+1])<<16 | uint32(sum[offset+2])<<8 | uint32(sum[offset+3])
	return fmt.Sprintf("%06d", value%1_000_000)
}
