package authn

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestApplicationPolicyMachineAndManager(t *testing.T) {
	now := time.Date(2026, 10, 25, 8, 0, 0, 0, time.UTC)
	machine := NewApplicationPolicyMachine(func() time.Time { return now })
	policy := ApplicationAuthPolicy{TenantID: "t1", AppID: "pc", Mode: ModeAny, Methods: []AuthMethodPolicy{{Method: MethodPassword, Enabled: true, Required: true, MinimumAssurance: 1}, {Method: MethodBearer, Enabled: false}}}
	state, events, err := machine.Put(ApplicationPolicyState{}, policy, "admin")
	if err != nil || state.Version != 1 || len(events) != 1 || !events[0].Valid() {
		t.Fatalf("put=%#v events=%#v err=%v", state, events, err)
	}
	policy, _ = state.Find("t1", "pc")
	principal := Principal{Type: PrincipalUser, ID: "u1", TenantID: "t1"}
	result := authenticatedProof(principal, MethodPassword, 1)
	result.SecurityContext.Credential.Evidence[0].AuthenticatedAt = now
	manager := mustManager(t, ModeFirst, fakeAuthenticator{name: "password", method: MethodPassword, result: result}, fakeAuthenticator{name: "bearer", method: MethodBearer, result: NotApplicable()})
	authenticated := manager.Authenticate(context.Background(), AuthRequest{TenantID: "t1", AppID: "pc", Credentials: []Credential{{Kind: CredentialPassword}}, ApplicationPolicy: &policy})
	if authenticated.Status != AuthAuthenticated || len(authenticated.AuditEvents) != 1 {
		t.Fatalf("result=%#v", authenticated)
	}
	rejected := manager.Authenticate(context.Background(), AuthRequest{TenantID: "t1", AppID: "pc", Credentials: []Credential{{Kind: CredentialBearer}}, ApplicationPolicy: &policy})
	if rejected.Status != AuthRejected || !errors.Is(rejected.Err, ErrMethodDisabled) {
		t.Fatalf("rejected=%#v", rejected)
	}
	state, _, err = machine.SetStatus(state, "t1", "pc", ApplicationPolicySuspended, "admin")
	if err != nil || state.Policies[0].Status != ApplicationPolicySuspended {
		t.Fatal(err)
	}
	state, _, err = machine.Remove(state, "t1", "pc", "admin")
	if err != nil || len(state.Policies) != 0 {
		t.Fatal(err)
	}
}

func TestApplicationPolicyRejectsMissingFreshRequiredEvidence(t *testing.T) {
	now := time.Now()
	policy := ApplicationAuthPolicy{TenantID: "t1", AppID: "pc", Mode: ModeFirst, Status: ApplicationPolicyActive, Methods: []AuthMethodPolicy{{Method: MethodPassword, Enabled: true, Required: true, MinimumAssurance: 2, MaximumAge: time.Minute}}}
	principal := Principal{Type: PrincipalUser, ID: "u1", TenantID: "t1"}
	manager := mustManager(t, ModeFirst, fakeAuthenticator{name: "password", method: MethodPassword, result: authenticatedProof(principal, MethodPassword, 1)})
	result := manager.Authenticate(context.Background(), AuthRequest{TenantID: "t1", AppID: "pc", ApplicationPolicy: &policy})
	if result.Status != AuthRejected {
		t.Fatalf("result=%#v now=%v", result, now)
	}
}

func TestApplicationPolicyValidationAndUpdate(t *testing.T) {
	machine := NewApplicationPolicyMachine(nil)
	valid := ApplicationAuthPolicy{TenantID: "t", AppID: "a", Mode: ModeFirst, Methods: []AuthMethodPolicy{{Method: MethodPassword, Enabled: true}}}
	state, _, err := machine.Put(ApplicationPolicyState{}, valid, "x")
	if err != nil {
		t.Fatal(err)
	}
	valid.Methods[0].Priority = 2
	state, _, err = machine.Put(state, valid, "x")
	if err != nil || state.Policies[0].Version != 2 {
		t.Fatal(err)
	}
	if _, found := state.Find("missing", "a"); found {
		t.Fatal("unexpected policy")
	}
	invalid := valid
	invalid.Methods = append(invalid.Methods, invalid.Methods[0])
	if _, _, err = machine.Put(state, invalid, "x"); !errors.Is(err, ErrInvalidApplicationPolicy) {
		t.Fatalf("err=%v", err)
	}
	if _, _, err = machine.SetStatus(state, "missing", "a", ApplicationPolicySuspended, "x"); !errors.Is(err, ErrApplicationPolicyMissing) {
		t.Fatalf("err=%v", err)
	}
	manager := mustManager(t, ModeFirst, fakeAuthenticator{name: "password", method: MethodPassword, result: NotApplicable()})
	for _, kind := range []string{CredentialSession, CredentialBearer, CredentialAPIKey, CredentialMTLS, "unknown"} {
		policy := valid
		result := manager.Authenticate(context.Background(), AuthRequest{TenantID: "t", AppID: "a", Credentials: []Credential{{Kind: kind}}, ApplicationPolicy: &policy})
		if kind != "unknown" && result.Status != AuthRejected {
			t.Fatalf("kind=%s result=%#v", kind, result)
		}
	}
}

func TestApplicationPolicyValidatesActualEvidenceAndRegisteredAuthenticators(t *testing.T) {
	now := time.Date(2026, 10, 27, 9, 0, 0, 0, time.UTC)
	policy := ApplicationAuthPolicy{TenantID: "t", AppID: "pc", Mode: ModeFirst, Status: ApplicationPolicyActive, Methods: []AuthMethodPolicy{{Method: MethodPassword, Enabled: true, Provider: "local", MinimumAssurance: 2, MaximumAge: time.Minute}}}
	principal := Principal{Type: PrincipalUser, ID: "u", TenantID: "t"}
	result := authenticatedProof(principal, MethodPassword, 1)
	result.SecurityContext.Credential.Evidence[0] = AuthenticationEvidence{Method: MethodPassword, Provider: "local", Assurance: 1, AuthenticatedAt: now}
	manager, err := NewManagerWithOptions(ModeFirst, []Authenticator{fakeAuthenticator{name: "password", method: MethodPassword, result: result}}, WithManagerClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	request := AuthRequest{TenantID: "t", AppID: "pc", Credentials: []Credential{{Kind: CredentialPassword, Attributes: map[string]string{"provider": "forged"}}}, ApplicationPolicy: &policy}
	if authenticated := manager.Authenticate(context.Background(), request); authenticated.Status != AuthRejected || !errors.Is(authenticated.Err, ErrStepUpRequired) {
		t.Fatalf("result=%#v", authenticated)
	}

	result = authenticatedProof(principal, MethodPassword, 2)
	result.SecurityContext.Credential.Evidence[0] = AuthenticationEvidence{Method: MethodPassword, Provider: "local", Assurance: 2, AuthenticatedAt: now}
	manager, _ = NewManagerWithOptions(ModeFirst, []Authenticator{fakeAuthenticator{name: "password", method: MethodPassword, result: result}}, WithManagerClock(func() time.Time { return now }))
	if authenticated := manager.Authenticate(context.Background(), request); authenticated.Status != AuthAuthenticated {
		t.Fatalf("result=%#v", authenticated)
	}

	missing := policy
	missing.Methods = append(missing.Methods, AuthMethodPolicy{Method: MethodWebAuthn, Enabled: true})
	request.ApplicationPolicy = &missing
	if authenticated := manager.Authenticate(context.Background(), request); authenticated.Status != AuthRejected || !errors.Is(authenticated.Err, ErrInvalidApplicationPolicy) {
		t.Fatalf("missing authenticator result=%#v", authenticated)
	}
}
