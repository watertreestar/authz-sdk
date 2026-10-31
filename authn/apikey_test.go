package authn

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type fakeAPIKeyVerifier struct {
	identity APIKeyIdentity
	err      error
	raw      string
}

func (v *fakeAPIKeyVerifier) VerifyAPIKey(_ context.Context, raw string) (APIKeyIdentity, error) {
	v.raw = raw
	return v.identity, v.err
}

func TestAPIKeyAuthenticator(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	principal := Principal{Type: PrincipalService, ID: "svc", TenantID: "t1"}
	for _, tt := range []struct {
		name     string
		creds    []Credential
		identity APIKeyIdentity
		err      error
		status   AuthStatus
		want     error
	}{
		{name: "absent", status: AuthNotApplicable},
		{name: "duplicate", creds: []Credential{{Kind: CredentialAPIKey, Value: "a"}, {Kind: CredentialAPIKey, Value: "b"}}, status: AuthRejected, want: ErrCredentialConflict},
		{name: "invalid", creds: []Credential{{Kind: CredentialAPIKey, Value: "secret-value"}}, err: errors.New("bad"), status: AuthRejected, want: ErrInvalidCredentials},
		{name: "expired", creds: []Credential{{Kind: CredentialAPIKey, Value: "key"}}, identity: APIKeyIdentity{Principal: principal, ExpiresAt: now}, status: AuthRejected, want: ErrExpiredCredentials},
		{name: "revoked", creds: []Credential{{Kind: CredentialAPIKey, Value: "key"}}, identity: APIKeyIdentity{Principal: principal, Revoked: true}, status: AuthRejected, want: ErrInvalidCredentials},
		{name: "success", creds: []Credential{{Kind: CredentialAPIKey, Value: " key "}}, identity: APIKeyIdentity{Principal: principal, ExpiresAt: now.Add(time.Hour), Assurance: 2}, status: AuthAuthenticated},
	} {
		t.Run(tt.name, func(t *testing.T) {
			verifier := &fakeAPIKeyVerifier{identity: tt.identity, err: tt.err}
			a, err := NewAPIKeyAuthenticator(verifier, WithAPIKeyClock(func() time.Time { return now }))
			if err != nil {
				t.Fatal(err)
			}
			result := a.Authenticate(context.Background(), AuthRequest{Credentials: tt.creds})
			if result.Status != tt.status || (tt.want != nil && !errors.Is(result.Err, tt.want)) {
				t.Fatalf("result=%#v", result)
			}
			if result.Err != nil && strings.Contains(result.Err.Error(), "secret-value") {
				t.Fatal("raw key leaked")
			}
			if tt.status == AuthAuthenticated && (verifier.raw != "key" || result.SecurityContext.Credential.Evidence[0].Method != MethodAPIKey || result.SecurityContext.EffectiveAssurance() != 2) {
				t.Fatalf("result=%#v raw=%q", result, verifier.raw)
			}
		})
	}
}
