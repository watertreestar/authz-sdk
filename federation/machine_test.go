package federation

import (
	"errors"
	"testing"
	"time"
)

func TestJITProvisioningAndIssuerSubjectUniqueness(t *testing.T) {
	now := time.Date(2026, 10, 28, 8, 0, 0, 0, time.UTC)
	m := NewMachine(WithClock(func() time.Time { return now }))
	state, _, err := m.RegisterProvider(State{}, Provider{ID: "p1", TenantID: "t1", AppID: "a1", Kind: ProviderOIDC, Issuer: "https://idp", ProvisioningMode: ProvisioningJIT, ClaimMapping: ClaimMapping{Subject: "sub", Email: "email", Attributes: map[string]string{"external_group": "groups"}}}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	input := BeginInput{RequestID: "r1", IdentityID: "fi1", BindingID: "b1", ProviderID: "p1", ExpiresAt: now.Add(time.Hour), Assertion: ValidatedAssertion{ProviderID: "p1", Issuer: "https://idp", Claims: map[string][]string{"sub": {"CaseSensitive"}, "email": {"u@example.com"}, "groups": {"ops"}}}}
	state, request, effects, _, err := m.BeginProvisioning(state, input, "system")
	if err != nil || request.Status != RequestApproved || len(effects) != 2 {
		t.Fatalf("request=%+v effects=%+v err=%v", request, effects, err)
	}
	state, _, err = m.CompleteProvisioning(state, "r1", "account-1", "system")
	if err != nil || len(state.Identities) != 1 || state.Identities[0].Subject != "CaseSensitive" {
		t.Fatalf("state=%+v err=%v", state, err)
	}
	_, existing, effects, events, err := m.BeginProvisioning(state, input, "system")
	if err != nil || existing.AccountID != "account-1" || len(effects) != 0 || len(events) != 0 {
		t.Fatalf("existing=%+v err=%v", existing, err)
	}
}

func TestApprovalInviteAndProviderTrust(t *testing.T) {
	now := time.Date(2026, 10, 28, 8, 0, 0, 0, time.UTC)
	m := NewMachine(WithClock(func() time.Time { return now }))
	state, _, _ := m.RegisterProvider(State{}, Provider{ID: "p", TenantID: "t", Kind: ProviderSAML, Issuer: "urn:idp", ProvisioningMode: ProvisioningApproval, ClaimMapping: ClaimMapping{Subject: "name_id"}}, "admin")
	input := BeginInput{RequestID: "r", IdentityID: "i", BindingID: "b", ProviderID: "p", ExpiresAt: now.Add(time.Hour), Assertion: ValidatedAssertion{ProviderID: "p", Issuer: "urn:idp", Claims: map[string][]string{"name_id": {"subject"}}}}
	state, request, effects, _, err := m.BeginProvisioning(state, input, "system")
	if err != nil || request.Status != RequestPending || len(effects) != 0 {
		t.Fatalf("request=%+v err=%v", request, err)
	}
	state, effects, _, err = m.DecideProvisioning(state, "r", true, "reviewer")
	if err != nil || len(effects) != 2 {
		t.Fatalf("effects=%+v err=%v", effects, err)
	}
	_, _, _, _, err = m.BeginProvisioning(state, BeginInput{RequestID: "x", IdentityID: "x", BindingID: "x", ProviderID: "p", ExpiresAt: now.Add(time.Hour), Assertion: ValidatedAssertion{ProviderID: "p", Issuer: "wrong", Claims: map[string][]string{"name_id": {"s"}}}}, "system")
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("expected denied, got %v", err)
	}
}

func TestInviteConsumedOnceAndDisableEffects(t *testing.T) {
	now := time.Date(2026, 10, 28, 8, 0, 0, 0, time.UTC)
	m := NewMachine(WithClock(func() time.Time { return now }))
	state, _, _ := m.RegisterProvider(State{}, Provider{ID: "p", TenantID: "t", Kind: ProviderOIDC, Issuer: "iss", ProvisioningMode: ProvisioningInvite, ClaimMapping: ClaimMapping{Subject: "sub"}}, "a")
	state, _, err := m.CreateInvitation(state, Invitation{ID: "v", TenantID: "t", ProviderID: "p", Issuer: "iss", Subject: "s", ExpiresAt: now.Add(time.Hour)}, "a")
	if err != nil {
		t.Fatal(err)
	}
	in := BeginInput{RequestID: "r", IdentityID: "i", BindingID: "b", ProviderID: "p", InviteID: "v", ExpiresAt: now.Add(time.Hour), Assertion: ValidatedAssertion{ProviderID: "p", Issuer: "iss", Claims: map[string][]string{"sub": {"s"}}}}
	state, _, _, _, err = m.BeginProvisioning(state, in, "a")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = m.CompleteProvisioning(state, "r", "acct", "a")
	if err != nil {
		t.Fatal(err)
	}
	state, effects, _, err := m.SetIdentityStatus(state, "i", IdentityDisabled, "a")
	if err != nil || len(effects) != 1 {
		t.Fatalf("effects=%+v err=%v", effects, err)
	}
	in.RequestID = "r2"
	in.IdentityID = "i2"
	_, _, _, _, err = m.BeginProvisioning(state, in, "a")
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("disabled identity must be denied: %v", err)
	}
}

func TestInvitationAndProvisioningExpire(t *testing.T) {
	now := time.Date(2026, 10, 28, 8, 0, 0, 0, time.UTC)
	m := NewMachine(WithClock(func() time.Time { return now }))
	state, _, _ := m.RegisterProvider(State{}, Provider{ID: "p", TenantID: "t", Kind: ProviderOIDC, Issuer: "iss", ProvisioningMode: ProvisioningApproval, ClaimMapping: ClaimMapping{Subject: "sub"}}, "a")
	state, _, err := m.CreateInvitation(state, Invitation{ID: "v", TenantID: "t", ProviderID: "p", Issuer: "iss", Subject: "s", ExpiresAt: now.Add(time.Minute)}, "a")
	if err != nil {
		t.Fatal(err)
	}
	input := BeginInput{RequestID: "r", IdentityID: "i", BindingID: "b", ProviderID: "p", ExpiresAt: now.Add(time.Minute), Assertion: ValidatedAssertion{ProviderID: "p", Issuer: "iss", Claims: map[string][]string{"sub": {"s"}}}}
	state, _, _, _, err = m.BeginProvisioning(state, input, "a")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	state, _, err = m.ExpireInvitation(state, "v", "a")
	if err != nil || state.Invitations[0].Status != InviteExpired {
		t.Fatalf("state=%+v err=%v", state, err)
	}
	state, _, err = m.ExpireProvisioning(state, "r", "a")
	if err != nil || state.Requests[0].Status != RequestExpired {
		t.Fatalf("state=%+v err=%v", state, err)
	}
}

func TestProviderToggleInvitationRevokeAndApprovalDeny(t *testing.T) {
	now := time.Date(2026, 10, 28, 8, 0, 0, 0, time.UTC)
	m := NewMachine(WithClock(func() time.Time { return now }))
	state, _, err := m.RegisterProvider(State{}, Provider{ID: "p", TenantID: "t", Kind: ProviderOIDC, Issuer: "iss", ProvisioningMode: ProvisioningApproval, ClaimMapping: ClaimMapping{Subject: "sub"}}, "a")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = m.SetProviderEnabled(state, "p", false, "a")
	if err != nil || state.Providers[0].Enabled {
		t.Fatalf("state=%+v err=%v", state, err)
	}
	state, _, err = m.SetProviderEnabled(state, "p", true, "a")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = m.CreateInvitation(state, Invitation{ID: "v", TenantID: "t", ProviderID: "p", Issuer: "iss", Subject: "s", ExpiresAt: now.Add(time.Hour)}, "a")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = m.RevokeInvitation(state, "v", "a")
	if err != nil || state.Invitations[0].Status != InviteRevoked {
		t.Fatalf("state=%+v err=%v", state, err)
	}
	input := BeginInput{RequestID: "r", IdentityID: "i", BindingID: "b", ProviderID: "p", ExpiresAt: now.Add(time.Hour), Assertion: ValidatedAssertion{ProviderID: "p", Issuer: "iss", Claims: map[string][]string{"sub": {"s"}}}}
	state, _, _, _, err = m.BeginProvisioning(state, input, "a")
	if err != nil {
		t.Fatal(err)
	}
	state, effects, _, err := m.DecideProvisioning(state, "r", false, "reviewer")
	if err != nil || len(effects) != 0 || state.Requests[0].Status != RequestDenied {
		t.Fatalf("state=%+v effects=%+v err=%v", state, effects, err)
	}
}
