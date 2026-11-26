package authn

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/challenge"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

func TestProofAuthenticatorsProduceTrustedEvidence(t *testing.T) {
	now := time.Date(2026, 10, 29, 14, 0, 0, 0, time.UTC)
	principal := Principal{Type: PrincipalUser, ID: "user-1", TenantID: "tenant-1"}
	tests := []struct {
		name   string
		method AuthMethod
		kind   string
		new    func(ProofVerifier, ...ProofOption) (*ProofAuthenticator, error)
	}{
		{name: "oidc", method: MethodOIDC, kind: CredentialOIDCCallback, new: NewOIDCCallbackAuthenticator},
		{name: "totp", method: MethodTOTP, kind: CredentialTOTP, new: NewTOTPAuthenticator},
		{name: "webauthn", method: MethodWebAuthn, kind: CredentialWebAuthn, new: NewWebAuthnAuthenticator},
		{name: "sms", method: MethodSMS, kind: CredentialSMS, new: NewSMSAuthenticator},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			verifier := ProofVerifierFunc(func(_ context.Context, method AuthMethod, request AuthRequest, credential Credential) (VerifiedProof, error) {
				if method != test.method || credential.Value != "secret-proof" || request.AppID != "app-1" {
					t.Fatal("verifier received wrong input")
				}
				return VerifiedProof{
					Principal: principal, CredentialID: "credential-1", Provider: "provider-1", Issuer: "https://issuer.example", AppID: "app-1",
					VerificationID: "verification-1", AuthenticatedAt: now.Add(-time.Minute), VerifiedAt: now, Assurance: 2, UserVerified: true,
					ChallengeProof: validChallengeProof(test.method, now, "verification-1"),
				}, nil
			})
			authenticator, err := test.new(verifier, WithProofClock(func() time.Time { return now }))
			if err != nil {
				t.Fatal(err)
			}
			result := authenticator.Authenticate(context.Background(), AuthRequest{TenantID: "tenant-1", AppID: "app-1", Credentials: []Credential{{Kind: test.kind, Value: "secret-proof"}}})
			if result.Status != AuthAuthenticated || result.SecurityContext.Credential.Evidence[0].Method != test.method || result.SecurityContext.Credential.CredentialID != "credential-1" || len(result.SecurityContext.Credential.Evidence) != 1 {
				t.Fatalf("result=%#v", result)
			}
			evidence := result.SecurityContext.Credential.Evidence[0]
			if evidence.VerificationID != "verification-1" || evidence.Provider != "provider-1" || evidence.Assurance != 2 || evidence.AuthenticatedAt != now.Add(-time.Minute) {
				t.Fatalf("evidence=%#v", evidence)
			}
		})
	}
}

func TestProofAuthenticatorFailsClosed(t *testing.T) {
	now := time.Date(2026, 10, 29, 14, 0, 0, 0, time.UTC)
	base := VerifiedProof{
		Principal: Principal{Type: PrincipalUser, ID: "user-1", TenantID: "tenant-1"}, CredentialID: "credential-1", Provider: "provider", Issuer: "issuer", AppID: "app-1",
		VerificationID: "verification", AuthenticatedAt: now, VerifiedAt: now, Assurance: 2, UserVerified: true, ChallengeProof: validChallengeProof(MethodWebAuthn, now, "verification"),
	}
	invalid := []VerifiedProof{
		func() VerifiedProof { value := base; value.VerificationID = ""; return value }(),
		func() VerifiedProof { value := base; value.Principal.TenantID = "other"; return value }(),
		func() VerifiedProof { value := base; value.AppID = "other"; return value }(),
		func() VerifiedProof { value := base; value.VerifiedAt = now.Add(-6 * time.Minute); return value }(),
		func() VerifiedProof { value := base; value.AuthenticatedAt = now.Add(time.Second); return value }(),
		func() VerifiedProof { value := base; value.UserVerified = false; return value }(),
		func() VerifiedProof { value := base; value.ChallengeProof = challenge.Proof{}; return value }(),
		func() VerifiedProof { value := base; value.ChallengeProof.BindingID = "other"; return value }(),
	}
	for _, proof := range invalid {
		verifier := ProofVerifierFunc(func(context.Context, AuthMethod, AuthRequest, Credential) (VerifiedProof, error) { return proof, nil })
		authenticator, _ := NewWebAuthnAuthenticator(verifier, WithProofClock(func() time.Time { return now }))
		result := authenticator.Authenticate(context.Background(), AuthRequest{TenantID: "tenant-1", AppID: "app-1", Credentials: []Credential{{Kind: CredentialWebAuthn, Value: "proof"}}})
		if result.Status != AuthRejected || !errors.Is(result.Err, ErrInvalidCredentials) {
			t.Fatalf("accepted proof %#v: %#v", proof, result)
		}
	}
	unavailable := ProofVerifierFunc(func(context.Context, AuthMethod, AuthRequest, Credential) (VerifiedProof, error) {
		return VerifiedProof{}, sdkerr.New(sdkerr.CodeAuthUnavailable, sdkerr.ClassUnavailable, "down")
	})
	authenticator, _ := NewTOTPAuthenticator(unavailable, WithProofClock(func() time.Time { return now }))
	result := authenticator.Authenticate(context.Background(), AuthRequest{TenantID: "tenant-1", AppID: "app-1", Credentials: []Credential{{Kind: CredentialTOTP, Value: "123456"}}})
	if result.Status != AuthRejected || !errors.Is(result.Err, ErrAuthenticationUnavailable) {
		t.Fatalf("unavailable result=%#v", result)
	}
}

func TestProofAuthenticatorParticipatesInPolicyAndStepUp(t *testing.T) {
	now := time.Date(2026, 10, 29, 14, 0, 0, 0, time.UTC)
	verifier := ProofVerifierFunc(func(context.Context, AuthMethod, AuthRequest, Credential) (VerifiedProof, error) {
		return VerifiedProof{Principal: Principal{Type: PrincipalUser, ID: "user-1", TenantID: "tenant-1"}, CredentialID: "totp-1", Provider: "local", AppID: "app-1", VerificationID: "attempt-1", AuthenticatedAt: now, VerifiedAt: now, Assurance: 2, ChallengeProof: validChallengeProof(MethodTOTP, now, "attempt-1")}, nil
	})
	authenticator, _ := NewTOTPAuthenticator(verifier, WithProofClock(func() time.Time { return now }))
	manager, err := NewManagerWithOptions(ModeFirst, []Authenticator{authenticator}, WithManagerClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	policy := ApplicationAuthPolicy{TenantID: "tenant-1", AppID: "app-1", Mode: ModeFirst, Status: ApplicationPolicyActive, Methods: []AuthMethodPolicy{{Method: MethodTOTP, Enabled: true, Required: true, Provider: "local", MinimumAssurance: 2, MaximumAge: time.Minute}}}
	result := manager.Authenticate(context.Background(), AuthRequest{TenantID: "tenant-1", AppID: "app-1", ApplicationPolicy: &policy, RequiredMethods: []AuthMethod{MethodTOTP}, RequiredAssurance: 2, Credentials: []Credential{{Kind: CredentialTOTP, Value: "123456"}}})
	if result.Status != AuthAuthenticated {
		t.Fatalf("result=%#v", result)
	}
}

func validChallengeProof(method AuthMethod, now time.Time, id string) challenge.Proof {
	return challenge.Proof{SchemaVersion: challenge.SchemaVersion, Purpose: proofPurpose(method), TenantID: "tenant-1", BindingID: "app-1", ChallengeID: id, ConsumedAt: now, ExpiresAt: now.Add(time.Minute)}
}
