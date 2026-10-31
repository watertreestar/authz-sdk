package authn

import (
	"context"
	"errors"
	"testing"
)

type fakeAuthenticator struct {
	name   string
	method AuthMethod
	result AuthResult
}

func (f fakeAuthenticator) Name() string       { return f.name }
func (f fakeAuthenticator) Method() AuthMethod { return f.method }
func (f fakeAuthenticator) Authenticate(context.Context, AuthRequest) AuthResult {
	return f.result
}

func TestManagerFirst(t *testing.T) {
	principal := Principal{Type: PrincipalUser, ID: "u1", TenantID: "t1"}
	manager := mustManager(t, ModeFirst,
		fakeAuthenticator{name: "session", method: MethodSession, result: NotApplicable()},
		fakeAuthenticator{name: "bearer", method: MethodBearer, result: authenticatedProof(principal, MethodBearer, 1)},
	)
	result := manager.Authenticate(context.Background(), AuthRequest{TenantID: "t1"})
	if result.Status != AuthAuthenticated || result.SecurityContext.Principal.ID != "u1" {
		t.Fatalf("result = %#v", result)
	}
}

func TestManagerAnyRejectsInvalidCredentialWithoutDowngrade(t *testing.T) {
	principal := Principal{Type: PrincipalUser, ID: "u1", TenantID: "t1"}
	manager := mustManager(t, ModeAny,
		fakeAuthenticator{name: "session", method: MethodSession, result: authenticatedProof(principal, MethodSession, 1)},
		fakeAuthenticator{name: "bearer", method: MethodBearer, result: Rejected(ErrExpiredCredentials)},
	)
	result := manager.Authenticate(context.Background(), AuthRequest{})
	if result.Status != AuthRejected || !errors.Is(result.Err, ErrExpiredCredentials) {
		t.Fatalf("result = %#v", result)
	}
}

func TestManagerAnyMergesSamePrincipal(t *testing.T) {
	principal := Principal{Type: PrincipalUser, ID: "u1", TenantID: "t1"}
	manager := mustManager(t, ModeAny,
		fakeAuthenticator{name: "session", method: MethodSession, result: authenticatedProof(principal, MethodSession, 1)},
		fakeAuthenticator{name: "webauthn", method: MethodWebAuthn, result: authenticatedProof(principal, MethodWebAuthn, 3)},
	)
	result := manager.Authenticate(context.Background(), AuthRequest{RequiredAssurance: 2})
	if result.Status != AuthAuthenticated || result.SecurityContext.EffectiveAssurance() != 3 {
		t.Fatalf("result = %#v", result)
	}
	if len(result.SecurityContext.Credential.Evidence) != 2 {
		t.Fatalf("methods = %v", result.SecurityContext.Credential.Evidence)
	}
}

func TestManagerDetectsCredentialConflict(t *testing.T) {
	manager := mustManager(t, ModeAny,
		fakeAuthenticator{name: "session", method: MethodSession, result: authenticatedProof(Principal{Type: PrincipalUser, ID: "u1"}, MethodSession, 1)},
		fakeAuthenticator{name: "bearer", method: MethodBearer, result: authenticatedProof(Principal{Type: PrincipalUser, ID: "u2"}, MethodBearer, 1)},
	)
	result := manager.Authenticate(context.Background(), AuthRequest{})
	if result.Status != AuthRejected || !errors.Is(result.Err, ErrCredentialConflict) {
		t.Fatalf("result = %#v", result)
	}
}

func TestManagerAllRequiresEveryAuthenticator(t *testing.T) {
	manager := mustManager(t, ModeAll,
		fakeAuthenticator{name: "password", method: MethodPassword, result: authenticatedProof(Principal{Type: PrincipalUser, ID: "u1"}, MethodPassword, 1)},
		fakeAuthenticator{name: "totp", method: MethodTOTP, result: NotApplicable()},
	)
	result := manager.Authenticate(context.Background(), AuthRequest{})
	if result.Status != AuthRejected || !errors.Is(result.Err, ErrNoCredentials) {
		t.Fatalf("result = %#v", result)
	}
}

func TestManagerEnforcesTenantAndAssurance(t *testing.T) {
	principal := Principal{Type: PrincipalUser, ID: "u1", TenantID: "t2"}
	manager := mustManager(t, ModeFirst,
		fakeAuthenticator{name: "session", method: MethodSession, result: authenticatedProof(principal, MethodSession, 1)},
	)
	result := manager.Authenticate(context.Background(), AuthRequest{TenantID: "t1", RequiredAssurance: 2})
	if result.Status != AuthRejected || !errors.Is(result.Err, ErrTenantBoundary) {
		t.Fatalf("result = %#v", result)
	}
}

func mustManager(t *testing.T, mode Mode, authenticators ...Authenticator) *Manager {
	t.Helper()
	manager, err := NewManager(mode, authenticators...)
	if err != nil {
		t.Fatal(err)
	}
	return manager
}
