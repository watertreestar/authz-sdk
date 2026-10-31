package authn

import (
	"context"
	"errors"
	"testing"
)

type fakeBearerVerifier struct {
	identity         BearerIdentity
	err              error
	token            string
	expectedAudience string
}

func (v *fakeBearerVerifier) VerifyBearer(_ context.Context, token, expectedAudience string) (BearerIdentity, error) {
	v.token = token
	v.expectedAudience = expectedAudience
	return v.identity, v.err
}

func TestBearerAuthenticatorRejectsNilVerifier(t *testing.T) {
	if _, err := NewBearerAuthenticator(nil); err == nil {
		t.Fatal("expected constructor error")
	}
}

func TestBearerAuthenticator(t *testing.T) {
	principal := Principal{Type: PrincipalService, ID: "svc", TenantID: "t1"}
	tests := []struct {
		name        string
		credentials []Credential
		verifierErr error
		wantStatus  AuthStatus
		wantErr     error
	}{
		{name: "not applicable", wantStatus: AuthNotApplicable},
		{name: "duplicate", credentials: []Credential{{Kind: CredentialBearer, Value: "a"}, {Kind: CredentialBearer, Value: "b"}}, wantStatus: AuthRejected, wantErr: ErrCredentialConflict},
		{name: "empty", credentials: []Credential{{Kind: CredentialBearer, Value: " "}}, wantStatus: AuthRejected, wantErr: ErrInvalidCredentials},
		{name: "invalid", credentials: []Credential{{Kind: CredentialBearer, Value: "bad"}}, verifierErr: errors.New("bad signature"), wantStatus: AuthRejected, wantErr: ErrInvalidCredentials},
		{name: "unavailable", credentials: []Credential{{Kind: CredentialBearer, Value: "token"}}, verifierErr: ErrAuthenticationUnavailable, wantStatus: AuthRejected, wantErr: ErrAuthenticationUnavailable},
		{name: "success", credentials: []Credential{{Kind: CredentialBearer, Value: " token "}}, wantStatus: AuthAuthenticated},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			verifier := &fakeBearerVerifier{identity: BearerIdentity{Principal: principal}, err: tt.verifierErr}
			authenticator, err := NewBearerAuthenticator(verifier)
			if err != nil {
				t.Fatal(err)
			}
			result := authenticator.Authenticate(context.Background(), AuthRequest{Credentials: tt.credentials, ExpectedAudience: "orders"})
			if result.Status != tt.wantStatus {
				t.Fatalf("status = %v, want %v; result=%#v", result.Status, tt.wantStatus, result)
			}
			if tt.wantErr != nil && !errors.Is(result.Err, tt.wantErr) {
				t.Fatalf("error = %v, want %v", result.Err, tt.wantErr)
			}
			if tt.wantStatus == AuthAuthenticated {
				if verifier.token != "token" || verifier.expectedAudience != "orders" {
					t.Fatalf("verification input = %q, %q", verifier.token, verifier.expectedAudience)
				}
				if result.SecurityContext.Credential.Evidence[0].Method != MethodBearer || result.SecurityContext.Principal.ID != "svc" {
					t.Fatalf("result = %#v", result)
				}
			}
		})
	}
}

func TestBearerAuthenticatorTenantBoundaryViaManager(t *testing.T) {
	verifier := &fakeBearerVerifier{identity: BearerIdentity{Principal: Principal{Type: PrincipalUser, ID: "u1", TenantID: "t2"}}}
	authenticator, err := NewBearerAuthenticator(verifier)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(ModeFirst, authenticator)
	if err != nil {
		t.Fatal(err)
	}
	result := manager.Authenticate(context.Background(), AuthRequest{
		TenantID: "t1", Credentials: []Credential{{Kind: CredentialBearer, Value: "token"}},
	})
	if !errors.Is(result.Err, ErrTenantBoundary) {
		t.Fatalf("result = %#v", result)
	}
}
