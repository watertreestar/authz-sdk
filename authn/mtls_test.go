package authn

import (
	"context"
	"errors"
	"testing"
)

type fakeMTLSVerifier struct {
	identity    MTLSIdentity
	err         error
	fingerprint string
	attributes  map[string]string
}

func (v *fakeMTLSVerifier) VerifyMTLS(_ context.Context, fingerprint string, attributes map[string]string) (MTLSIdentity, error) {
	v.fingerprint = fingerprint
	v.attributes = attributes
	return v.identity, v.err
}

func TestMTLSAuthenticator(t *testing.T) {
	principal := Principal{Type: PrincipalService, ID: "svc", TenantID: "t1"}
	for _, tt := range []struct {
		name   string
		creds  []Credential
		err    error
		status AuthStatus
		want   error
	}{
		{name: "absent", status: AuthNotApplicable},
		{name: "duplicate", creds: []Credential{{Kind: CredentialMTLS, Value: "a"}, {Kind: CredentialMTLS, Value: "b"}}, status: AuthRejected, want: ErrCredentialConflict},
		{name: "invalid", creds: []Credential{{Kind: CredentialMTLS, Value: "fp"}}, err: errors.New("unknown"), status: AuthRejected, want: ErrInvalidCredentials},
		{name: "success", creds: []Credential{{Kind: CredentialMTLS, Value: "fp", Attributes: map[string]string{"subject": "client"}}}, status: AuthAuthenticated},
	} {
		t.Run(tt.name, func(t *testing.T) {
			verifier := &fakeMTLSVerifier{identity: MTLSIdentity{Principal: principal, Assurance: 3}, err: tt.err}
			a, err := NewMTLSAuthenticator(verifier)
			if err != nil {
				t.Fatal(err)
			}
			result := a.Authenticate(context.Background(), AuthRequest{Credentials: tt.creds})
			if result.Status != tt.status || (tt.want != nil && !errors.Is(result.Err, tt.want)) {
				t.Fatalf("result=%#v", result)
			}
			if tt.status == AuthAuthenticated && (verifier.fingerprint != "fp" || verifier.attributes["subject"] != "client" || result.SecurityContext.EffectiveAssurance() != 3) {
				t.Fatalf("result=%#v", result)
			}
		})
	}
}
