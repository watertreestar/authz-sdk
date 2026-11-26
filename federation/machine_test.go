package federation

import (
	"errors"
	"github.com/watertreestar/authz-sdk/challenge"
	"testing"
	"time"
)

func TestJITProvisioningAndIssuerSubjectUniqueness(t *testing.T) {
	now := time.Date(2026, 10, 28, 8, 0, 0, 0, time.UTC)
	m := NewMachine(WithClock(func() time.Time { return now }))
	provider := oidcProvider("p1", "t1", "a1", "https://idp", ProvisioningJIT)
	provider.ClaimMapping = ClaimMapping{Subject: "sub", Email: "email", Attributes: map[string]string{"external_group": "groups"}}
	state, _, err := m.RegisterProvider(State{}, provider, "admin")
	if err != nil {
		t.Fatal(err)
	}
	input := BeginInput{RequestID: "r1", IdentityID: "fi1", BindingID: "b1", ProviderID: "p1", ExpiresAt: now.Add(time.Hour), Assertion: oidcAssertion("p1", "t1", "https://idp", now, map[string][]string{"sub": {"CaseSensitive"}, "email": {"u@example.com"}, "groups": {"ops", "security"}})}
	state, request, effects, _, err := m.BeginProvisioning(state, input, "system")
	if err != nil || request.Status != RequestApproved || len(effects) != 2 {
		t.Fatalf("request=%+v effects=%+v err=%v", request, effects, err)
	}
	mapped, err := MapClaims(state.Providers[0], input.Assertion)
	if err != nil || len(mapped.AttributeValues["external_group"]) != 2 {
		t.Fatalf("mapped=%+v err=%v", mapped, err)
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
	state, _, _ := m.RegisterProvider(State{}, samlProvider("p", "t", "", "urn:idp", ProvisioningApproval), "admin")
	input := BeginInput{RequestID: "r", IdentityID: "i", BindingID: "b", ProviderID: "p", ExpiresAt: now.Add(time.Hour), Assertion: samlAssertion("p", "t", "urn:idp", now, map[string][]string{"name_id": {"subject"}})}
	state, request, effects, _, err := m.BeginProvisioning(state, input, "system")
	if err != nil || request.Status != RequestPending || len(effects) != 0 {
		t.Fatalf("request=%+v err=%v", request, err)
	}
	state, effects, _, err = m.DecideProvisioning(state, "r", true, "reviewer")
	if err != nil || len(effects) != 2 {
		t.Fatalf("effects=%+v err=%v", effects, err)
	}
	wrong := samlAssertion("p", "t", "wrong", now, map[string][]string{"name_id": {"s"}})
	_, _, _, _, err = m.BeginProvisioning(state, BeginInput{RequestID: "x", IdentityID: "x", BindingID: "x", ProviderID: "p", ExpiresAt: now.Add(time.Hour), Assertion: wrong}, "system")
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("expected denied, got %v", err)
	}
}

func TestInviteConsumedOnceAndDisableEffects(t *testing.T) {
	now := time.Date(2026, 10, 28, 8, 0, 0, 0, time.UTC)
	m := NewMachine(WithClock(func() time.Time { return now }))
	state, _, _ := m.RegisterProvider(State{}, oidcProvider("p", "t", "", "iss", ProvisioningInvite), "a")
	state, _, err := m.CreateInvitation(state, Invitation{ID: "v", TenantID: "t", ProviderID: "p", Issuer: "iss", Subject: "s", ExpiresAt: now.Add(time.Hour)}, "a")
	if err != nil {
		t.Fatal(err)
	}
	in := BeginInput{RequestID: "r", IdentityID: "i", BindingID: "b", ProviderID: "p", InviteID: "v", ExpiresAt: now.Add(time.Hour), Assertion: oidcAssertion("p", "t", "iss", now, map[string][]string{"sub": {"s"}})}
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
	state, _, _ := m.RegisterProvider(State{}, oidcProvider("p", "t", "", "iss", ProvisioningApproval), "a")
	state, _, err := m.CreateInvitation(state, Invitation{ID: "v", TenantID: "t", ProviderID: "p", Issuer: "iss", Subject: "s", ExpiresAt: now.Add(time.Minute)}, "a")
	if err != nil {
		t.Fatal(err)
	}
	input := BeginInput{RequestID: "r", IdentityID: "i", BindingID: "b", ProviderID: "p", ExpiresAt: now.Add(time.Minute), Assertion: oidcAssertion("p", "t", "iss", now, map[string][]string{"sub": {"s"}})}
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
	state, _, err := m.RegisterProvider(State{}, oidcProvider("p", "t", "", "iss", ProvisioningApproval), "a")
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
	input := BeginInput{RequestID: "r", IdentityID: "i", BindingID: "b", ProviderID: "p", ExpiresAt: now.Add(time.Hour), Assertion: oidcAssertion("p", "t", "iss", now, map[string][]string{"sub": {"s"}})}
	state, _, _, _, err = m.BeginProvisioning(state, input, "a")
	if err != nil {
		t.Fatal(err)
	}
	state, effects, _, err := m.DecideProvisioning(state, "r", false, "reviewer")
	if err != nil || len(effects) != 0 || state.Requests[0].Status != RequestDenied {
		t.Fatalf("state=%+v effects=%+v err=%v", state, effects, err)
	}
}

func TestProviderTrustEvidenceFailsClosed(t *testing.T) {
	now := time.Date(2026, 10, 28, 8, 0, 0, 0, time.UTC)
	machine := NewMachine(WithClock(func() time.Time { return now }))
	provider := oidcProvider("p", "t", "", "https://idp", ProvisioningJIT)
	state, _, err := machine.RegisterProvider(State{}, provider, "admin")
	if err != nil {
		t.Fatal(err)
	}
	valid := oidcAssertion("p", "t", "https://idp", now, map[string][]string{"sub": {"subject"}, "email": {"u@example.com"}})
	cases := []ValidatedAssertion{
		func() ValidatedAssertion { value := valid; value.SignatureVerified = false; return value }(),
		func() ValidatedAssertion { value := valid; value.ReplayVerified = false; return value }(),
		func() ValidatedAssertion { value := valid; value.ChallengeProof = challenge.Proof{}; return value }(),
		func() ValidatedAssertion { value := valid; value.Audiences = []string{"other"}; return value }(),
		func() ValidatedAssertion { value := valid; value.Algorithm = "none"; return value }(),
		func() ValidatedAssertion { value := valid; value.Nonce = ""; return value }(),
	}
	for _, assertion := range cases {
		if _, err = MapClaims(state.Providers[0], assertion); !errors.Is(err, ErrDenied) {
			t.Fatalf("expected trust rejection for %+v, got %v", assertion, err)
		}
	}
	invalidProvider := provider
	invalidProvider.ID = "missing-trust"
	invalidProvider.OIDC = nil
	if _, _, err = machine.RegisterProvider(state, invalidProvider, "admin"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected missing trust rejection, got %v", err)
	}
	invalidProvider = provider
	invalidProvider.ID = "reserved-claim"
	invalidProvider.ClaimMapping.Attributes = map[string]string{"roles": "groups"}
	if _, _, err = machine.RegisterProvider(state, invalidProvider, "admin"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected authorization claim mapping rejection, got %v", err)
	}
}

func TestVerifiedEmailAccountLinkProofClosure(t *testing.T) {
	now := time.Date(2026, 10, 28, 8, 0, 0, 0, time.UTC)
	machine := NewMachine(WithClock(func() time.Time { return now }))
	provider := oidcProvider("p", "t", "app", "https://idp", ProvisioningApproval)
	provider.LinkPolicy = LinkVerifiedEmail
	state, _, err := machine.RegisterProvider(State{}, provider, "admin")
	if err != nil {
		t.Fatal(err)
	}
	assertion := oidcAssertion("p", "t", "https://idp", now, map[string][]string{"sub": {"external-user"}, "email": {"user@example.com"}})
	state, request, _, err := machine.BeginAccountLink(state, BeginLinkInput{RequestID: "link-1", IdentityID: "identity-1", ProviderID: "p", TargetAccountID: "account-1", TargetVerifiedEmail: "USER@example.com", Assertion: assertion, ExpiresAt: now.Add(time.Hour)}, "account-1")
	if err != nil || request.Status != RequestApproved {
		t.Fatalf("request=%+v err=%v", request, err)
	}
	state, effects, _, err := machine.PrepareAccountMutation(state, "link-1", "account-1")
	if err != nil || len(effects) != 1 || effects[0].Type != EffectLinkIdentity {
		t.Fatalf("effects=%+v err=%v", effects, err)
	}
	wrong := AccountMutationProof{RequestID: "link-1", TenantID: "other", Kind: MutationLink, TargetAccountID: "account-1", IdentityID: "identity-1", PreviousVersion: 1, NewVersion: 2, CompletedAt: now}
	if _, _, _, err = machine.ConfirmAccountMutation(state, "link-1", wrong, "account-1"); !errors.Is(err, ErrLinkInvalid) {
		t.Fatalf("expected proof tenant rejection, got %v", err)
	}
	proof := wrong
	proof.TenantID = "t"
	state, effects, _, err = machine.ConfirmAccountMutation(state, "link-1", proof, "account-1")
	if err != nil || len(effects) != 0 || len(state.Identities) != 1 || state.Identities[0].AccountID != "account-1" {
		t.Fatalf("state=%+v effects=%+v err=%v", state, effects, err)
	}
	if _, _, _, err = machine.ConfirmAccountMutation(state, "link-1", proof, "account-1"); !errors.Is(err, ErrLinkInvalid) {
		t.Fatalf("expected duplicate completion rejection, got %v", err)
	}
}

func TestUnverifiedEmailAndManualMerge(t *testing.T) {
	now := time.Date(2026, 10, 28, 8, 0, 0, 0, time.UTC)
	machine := NewMachine(WithClock(func() time.Time { return now }))
	provider := oidcProvider("p", "t", "app", "https://idp", ProvisioningApproval)
	provider.LinkPolicy = LinkVerifiedEmail
	state, _, err := machine.RegisterProvider(State{}, provider, "admin")
	if err != nil {
		t.Fatal(err)
	}
	assertion := oidcAssertion("p", "t", "https://idp", now, map[string][]string{"sub": {"external-user"}, "email": {"user@example.com"}})
	assertion.EmailVerified = false
	if _, _, _, err = machine.BeginAccountLink(state, BeginLinkInput{RequestID: "link", IdentityID: "identity", ProviderID: "p", TargetAccountID: "target", TargetVerifiedEmail: "user@example.com", Assertion: assertion, ExpiresAt: now.Add(time.Hour)}, "target"); !errors.Is(err, ErrLinkInvalid) {
		t.Fatalf("expected unverified email rejection, got %v", err)
	}
	state.Identities = append(state.Identities, FederatedIdentity{ID: "old-identity", TenantID: "t", AccountID: "source", Status: IdentityActive, Version: 1})
	state, _, err = machine.BeginAccountMerge(state, AccountMutationRequest{ID: "merge-1", TenantID: "t", SourceAccountID: "source", TargetAccountID: "target", ExpiresAt: now.Add(time.Hour)}, "source")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = machine.DecideAccountMutation(state, "merge-1", true, "reviewer")
	if err != nil {
		t.Fatal(err)
	}
	state, effects, _, err := machine.PrepareAccountMutation(state, "merge-1", "reviewer")
	if err != nil || len(effects) != 1 || effects[0].Type != EffectMergeAccounts {
		t.Fatalf("effects=%+v err=%v", effects, err)
	}
	proof := AccountMutationProof{RequestID: "merge-1", TenantID: "t", Kind: MutationMerge, SourceAccountID: "source", TargetAccountID: "target", PreviousVersion: 1, NewVersion: 2, CompletedAt: now}
	state, effects, _, err = machine.ConfirmAccountMutation(state, "merge-1", proof, "system")
	if err != nil || len(effects) != 3 || state.Identities[0].AccountID != "target" || state.AccountMutations[0].Status != RequestCompleted {
		t.Fatalf("state=%+v effects=%+v err=%v", state, effects, err)
	}
}

func oidcProvider(id, tenantID, appID, issuer string, mode ProvisioningMode) Provider {
	return Provider{ID: id, TenantID: tenantID, AppID: appID, Kind: ProviderOIDC, Issuer: issuer, ProvisioningMode: mode, LinkPolicy: LinkStrict, ClaimMapping: ClaimMapping{Subject: "sub", Email: "email"}, OIDC: &OIDCTrust{ClientID: "client", ExpectedAudiences: []string{"client"}, RedirectURI: "https://app.example/callback", AllowedAlgorithms: []string{"RS256"}}}
}

func samlProvider(id, tenantID, appID, issuer string, mode ProvisioningMode) Provider {
	return Provider{ID: id, TenantID: tenantID, AppID: appID, Kind: ProviderSAML, Issuer: issuer, ProvisioningMode: mode, LinkPolicy: LinkStrict, ClaimMapping: ClaimMapping{Subject: "name_id", Email: "email"}, SAML: &SAMLTrust{EntityID: issuer, Audiences: []string{"sp"}, CallbackID: "acs-1", AllowedAlgorithms: []string{"RSA-SHA256"}}}
}

func oidcAssertion(providerID, tenantID, issuer string, at time.Time, claims map[string][]string) ValidatedAssertion {
	return ValidatedAssertion{ProviderID: providerID, Issuer: issuer, Audiences: []string{"client"}, Algorithm: "RS256", Nonce: "nonce-1", ReplayID: "jti-1", VerificationID: "verification-1", SignatureVerified: true, ReplayVerified: true, EmailVerified: true, Claims: claims, AuthenticatedAt: at, VerifiedAt: at, ChallengeProof: federationChallengeProof(challenge.PurposeOIDCNonce, tenantID, providerID, "jti-1", at)}
}

func samlAssertion(providerID, tenantID, issuer string, at time.Time, claims map[string][]string) ValidatedAssertion {
	return ValidatedAssertion{ProviderID: providerID, Issuer: issuer, Audiences: []string{"sp"}, Algorithm: "RSA-SHA256", InResponseTo: "request-1", ReplayID: "assertion-1", VerificationID: "verification-1", SignatureVerified: true, ReplayVerified: true, EmailVerified: true, Claims: claims, AuthenticatedAt: at, VerifiedAt: at, ChallengeProof: federationChallengeProof(challenge.PurposeSAMLRequest, tenantID, providerID, "assertion-1", at)}
}

func federationChallengeProof(purpose challenge.Purpose, tenantID, providerID, replayID string, at time.Time) challenge.Proof {
	return challenge.Proof{SchemaVersion: challenge.SchemaVersion, Purpose: purpose, TenantID: tenantID, BindingID: providerID, ChallengeID: replayID, ConsumedAt: at, ExpiresAt: at.Add(5 * time.Minute)}
}
