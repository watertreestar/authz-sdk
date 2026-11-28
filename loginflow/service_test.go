package loginflow

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/accountsystem"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/oauthflow"
)

type serviceTestAuthenticator struct{}

func (serviceTestAuthenticator) Name() string             { return "service-test" }
func (serviceTestAuthenticator) Method() authn.AuthMethod { return authn.MethodBearer }
func (serviceTestAuthenticator) Authenticate(context.Context, authn.AuthRequest) authn.AuthResult {
	return authn.NotApplicable()
}

func serviceFixture(t *testing.T) (*Service, *atomicLoginHost, authn.Principal, time.Time) {
	t.Helper()
	s, m, issuer, _, now := fixture(t)
	system, err := accountsystem.New(accountsystem.Config{Name: "user", Authenticators: []authn.Authenticator{serviceTestAuthenticator{}}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := system.Principal(s.Scope.TenantID, "1001")
	if err != nil {
		t.Fatal(err)
	}
	s.Scope.SubjectID = p.ID
	s.Security.Scope = s.Scope
	s.Proof.Scope = s.Scope
	s.Policy.Rules[0].Limit = 10
	h := newHost(s, now)
	service, err := NewService(ServiceConfig{AccountSystem: system, Issuer: s.Scope.Issuer, AppID: "bank", ClientID: "ios", Dependencies: refreshDependencies(h, m, issuer, now), Snapshots: SnapshotProviderFunc(func(_ context.Context, q SnapshotQuery) (ServiceSnapshot, error) {
		if q.Scope != h.state.Scope || q.AppID != "bank" || q.ClientID != "ios" {
			return ServiceSnapshot{}, loginstate.ErrBindingInvalid
		}
		return ServiceSnapshot{State: h.load(q.ProofID), ClientType: "public"}, nil
	}), Sessions: SessionCatalogProviderFunc(func(_ context.Context, scope loginstate.Scope) (SessionCatalog, error) {
		if scope != h.state.Scope {
			return SessionCatalog{}, loginstate.ErrBindingInvalid
		}
		return catalogForTest(h.load("proof")), nil
	}), Authorities: RevocationAuthorityProviderFunc(func(_ context.Context, _ authn.SecurityContext, intent RevocationIntent) (RevocationAuthority, error) {
		if intent.Target != s.Scope || intent.Actor != s.Scope {
			return RevocationAuthority{}, loginstate.ErrBindingInvalid
		}
		return authority(h, now), nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	return service, h, p, now
}

// Build test authentication facts from committed rows, using the same online
// evaluator as strict JWT verification. No incoming claims are authoritative.
func serviceSecurity(t *testing.T, h *atomicLoginHost, p authn.Principal, tokenID string, now time.Time) authn.SecurityContext {
	t.Helper()
	s := h.load("proof")
	for _, token := range s.Tokens.Tokens {
		if token.ID != tokenID || token.Kind != "access_token" {
			continue
		}
		for _, entry := range catalogForTest(s).Entries {
			if entry.Session.Binding.SessionID != token.SessionID {
				continue
			}
			access := loginstate.Access{Profile: loginstate.UserSessionProfile, Binding: entry.Session.Binding, TokenID: token.ID, IssuedAt: token.IssuedAt, NotBefore: token.NotBefore, ExpiresAt: token.ExpiresAt, AuthenticatedAt: s.Proof.AuthenticatedAt, Methods: s.Proof.Methods, Assurance: s.Proof.Assurance, Scopes: token.Scopes, Audience: token.Audience}
			e, err := loginstate.EvaluateLifecycle(access, loginstate.Snapshot{Token: loginstate.TokenRecord{Access: access, Kind: "access_token", Version: s.Tokens.Version, Revoked: token.Revoked}, Session: entry.Session, Family: entry.Family, Security: entry.Security, Policy: entry.Policy}, now)
			if err != nil {
				t.Fatal(err)
			}
			b := access.Binding
			return authn.SecurityContext{Principal: p, Credential: authn.CredentialContext{CredentialProfile: access.Profile, Issuer: b.Issuer, AppID: b.AppID, ClientID: b.ClientID, SessionID: b.SessionID, RefreshFamilyID: b.FamilyID, TokenID: token.ID, ExpiresAt: token.ExpiresAt, Lifecycle: &e}}
		}
	}
	t.Fatal("missing committed token")
	return authn.SecurityContext{}
}

func serviceRequest(n int) LoginRequest { r := request(n); r.ActorID = ""; return r }

func TestServiceLoginSessionsRefreshAndSelfRevocation(t *testing.T) {
	s, h, principal, now := serviceFixture(t)
	ctx := context.Background()
	first, err := s.Login(ctx, principal, "proof", serviceRequest(1))
	if err != nil {
		t.Fatal(err)
	}
	h.addProof("second")
	second, err := s.Login(ctx, principal, "second", serviceRequest(2))
	if err != nil {
		t.Fatal(err)
	}
	security := serviceSecurity(t, h, principal, "jwt-1", now)
	page, err := s.Sessions(ctx, security, SessionQuery{})
	if err != nil || page.Total != 2 {
		t.Fatal(page, err)
	}
	if err := s.LogoutOthers(ctx, security, revokeRequest(3)); err != nil {
		t.Fatal(err)
	}
	r := refreshRequest(second.RefreshToken, 4)
	r.ActorID = ""
	if _, err := s.Refresh(ctx, principal, r); err == nil {
		t.Fatal("revoked device refreshed")
	}
	r = refreshRequest(first.RefreshToken, 5)
	r.ActorID = ""
	if _, err := s.Refresh(ctx, principal, r); err != nil {
		t.Fatal(err)
	}
	if err := s.LogoutAll(ctx, security, revokeRequest(6)); err != nil {
		t.Fatal(err)
	}
	assertChainRevoked(t, h)
	if h.state.Security.AuthVersion != 2 || !h.state.Security.AccountEnabled {
		t.Fatal("logout all barrier/freeze")
	}
}

func TestServiceRejectsForeignScopeAndUnavailableAuthority(t *testing.T) {
	s, h, p, now := serviceFixture(t)
	ctx := context.Background()
	admin, _ := accountsystem.SubjectID("admin", "1001")
	foreign := p
	foreign.ID = admin
	if _, err := s.Login(ctx, foreign, "proof", serviceRequest(1)); err == nil {
		t.Fatal("cross-system login")
	}
	if _, err := s.Login(ctx, p, "proof", serviceRequest(1)); err != nil {
		t.Fatal(err)
	}
	security := serviceSecurity(t, h, p, "jwt-1", now)
	for _, edit := range []func(*authn.SecurityContext){
		func(v *authn.SecurityContext) { v.Principal = foreign },
		func(v *authn.SecurityContext) { v.Credential.SessionID = "other" },
		func(v *authn.SecurityContext) { v.Credential.Lifecycle = nil },
		func(v *authn.SecurityContext) { v.Credential.ExpiresAt = now },
		func(v *authn.SecurityContext) { v.Principal.Actor = &p },
	} {
		bad := security.Clone()
		edit(&bad)
		if _, err := s.Sessions(ctx, bad, SessionQuery{}); err == nil {
			t.Fatal("invalid self context accepted")
		}
	}
	if _, err := s.Sessions(ctx, security, SessionQuery{AppID: "other"}); err == nil {
		t.Fatal("cross-app query")
	}
	s.config.Sessions = SessionCatalogProviderFunc(func(context.Context, loginstate.Scope) (SessionCatalog, error) {
		return SessionCatalog{}, loginstate.ErrUnavailable
	})
	if _, err := s.Sessions(ctx, security, SessionQuery{}); !errors.Is(err, loginstate.ErrUnavailable) {
		t.Fatal("provider failure swallowed", err)
	}
	s.config.Authorities = nil
	if err := s.Logout(ctx, security, revokeRequest(2)); err == nil {
		t.Fatal("invented authority")
	}
	if h.state.SessionRoots[0].Revoked {
		t.Fatal("unauthorized mutation")
	}
	s.config.Snapshots = SnapshotProviderFunc(func(context.Context, SnapshotQuery) (ServiceSnapshot, error) {
		state := h.load("proof")
		state.Scope.SubjectID = admin
		return ServiceSnapshot{State: state}, nil
	})
	if _, err := s.Login(ctx, p, "proof", serviceRequest(3)); err == nil {
		t.Fatal("foreign provider result accepted")
	}
}

func TestServiceDoesNotReleaseTokensOrRetryUnknownCommit(t *testing.T) {
	s, h, p, _ := serviceFixture(t)
	h.unknownAfterCommit = true
	result, err := s.Login(context.Background(), p, "proof", serviceRequest(1))
	if !errors.Is(err, loginstate.ErrCommitUnknown) || result != (LoginTokens{}) || len(h.operations) != 1 {
		t.Fatal("unknown outcome retried or leaked", result, err)
	}
}

func TestServiceConfidentialRefreshRequiresVerifier(t *testing.T) {
	s, h, p, now := serviceFixture(t)
	ctx := context.Background()
	pair, err := s.Login(ctx, p, "proof", serviceRequest(1))
	if err != nil {
		t.Fatal(err)
	}
	_, client := confidential(refreshState(h))
	h.clientVersions[client.ID] = client.Version
	s.config.Snapshots = SnapshotProviderFunc(func(context.Context, SnapshotQuery) (ServiceSnapshot, error) {
		return ServiceSnapshot{State: h.load("proof"), ClientType: "confidential", Client: client}, nil
	})
	r := refreshRequest(pair.RefreshToken, 2)
	r.ActorID = ""
	if _, err := s.Refresh(ctx, p, r); err == nil {
		t.Fatal("confidential client bypassed authentication")
	}
	input := oauthflow.ClientAuthenticationInput{Method: oauthflow.AuthMethodPrivateKeyJWT, Credential: "assertion"}
	if _, err := s.RefreshWithClientVerifier(ctx, p, r, input, nil); err == nil {
		t.Fatal("missing verifier accepted")
	}
	verifier := oauthflow.ClientAuthenticationVerifierFunc(func(_ context.Context, c oauthflow.ClientDefinition, proof oauthflow.ClientAuthenticationInput) (oauthflow.ClientAuthenticationEvidence, error) {
		return oauthflow.ClientAuthenticationEvidence{ClientID: c.ID, Method: proof.Method, VerificationID: "consumed-jti", VerifiedAt: now}, nil
	})
	if result, err := s.RefreshWithClientVerifier(ctx, p, r, input, verifier); err != nil || result.RefreshToken == "" {
		t.Fatal(result, err)
	}
}

func TestServiceSingleSessionLogout(t *testing.T) {
	for _, other := range []bool{false, true} {
		s, h, p, now := serviceFixture(t)
		ctx := context.Background()
		if _, err := s.Login(ctx, p, "proof", serviceRequest(1)); err != nil {
			t.Fatal(err)
		}
		h.addProof("second")
		if _, err := s.Login(ctx, p, "second", serviceRequest(2)); err != nil {
			t.Fatal(err)
		}
		security := serviceSecurity(t, h, p, "jwt-1", now)
		var err error
		selected := "session-1"
		if other {
			selected = "session-2"
			err = s.RevokeSession(ctx, security, selected, revokeRequest(3))
		} else {
			err = s.Logout(ctx, security, revokeRequest(3))
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, root := range h.state.SessionRoots {
			if root.Revoked != (root.Binding.SessionID == selected) {
				t.Fatal("wrong logout scope")
			}
		}
	}
}

func TestServiceAllSessionsCrossAppAndPagination(t *testing.T) {
	s, h, p, now := serviceFixture(t)
	ctx := context.Background()
	if _, err := s.Login(ctx, p, "proof", serviceRequest(1)); err != nil {
		t.Fatal(err)
	}
	h.addProof("second")
	if _, err := s.Login(ctx, p, "second", serviceRequest(2)); err != nil {
		t.Fatal(err)
	}
	// Add a session in another app ("reports") within the same internal subject.
	h.state.Security.AppID = "reports"
	h.addProof("reports-proof")
	rp := h.proofs["reports-proof"]
	rp.AppID = "reports"
	h.proofs[rp.ID] = rp
	if _, err := Login(ctx, h.load("reports-proof"), request(3), s.config.Dependencies); err != nil {
		t.Fatal(err)
	}
	h.state.Security.AppID = "bank"
	security := serviceSecurity(t, h, p, "jwt-1", now)

	// Existing Sessions() keeps single-app behavior unchanged.
	single, err := s.Sessions(ctx, security, SessionQuery{})
	if err != nil || single.Total != 2 {
		t.Fatalf("Sessions() broke single-app behavior: page=%+v err=%v", single, err)
	}
	if _, err := s.Sessions(ctx, security, SessionQuery{AppID: "reports"}); err == nil {
		t.Fatal("Sessions() allowed cross-app query")
	}

	// AllSessions() lists all apps and marks Current on the authenticated session.
	all, err := s.AllSessions(ctx, security, SessionQuery{})
	if err != nil || all.Total != 3 || len(all.Items) != 3 {
		t.Fatalf("AllSessions() failed: page=%+v err=%v", all, err)
	}
	currentCount := 0
	for _, item := range all.Items {
		if item.Current {
			currentCount++
			if item.SessionID != "session-1" || item.AppID != "bank" {
				t.Fatalf("wrong Current item: %+v", item)
			}
		}
	}
	if currentCount != 1 {
		t.Fatalf("expected exactly 1 Current session, got %d", currentCount)
	}

	// AllSessions() can filter by another app while still checking current session is active.
	reportsPage, err := s.AllSessions(ctx, security, SessionQuery{AppID: "reports"})
	if err != nil || reportsPage.Total != 1 || reportsPage.Items[0].AppID != "reports" || reportsPage.Items[0].Current {
		t.Fatalf("AllSessions(AppID=reports) failed: page=%+v err=%v", reportsPage, err)
	}

	// Pagination across apps with version check.
	page1, err := s.AllSessions(ctx, security, SessionQuery{Limit: 1})
	if err != nil || len(page1.Items) != 1 || page1.NextOffset != 1 {
		t.Fatalf("page1=%+v err=%v", page1, err)
	}
	page2, err := s.AllSessions(ctx, security, SessionQuery{Offset: page1.NextOffset, Limit: 2, Version: page1.Version})
	if err != nil || len(page2.Items) != 2 || page2.NextOffset != -1 {
		t.Fatalf("page2=%+v err=%v", page2, err)
	}
	if _, err := s.AllSessions(ctx, security, SessionQuery{Offset: 1, Limit: 1, Version: page1.Version + 1}); !errors.Is(err, loginstate.ErrCommitConflict) {
		t.Fatalf("stale catalog version accepted: %v", err)
	}

	// Self-service LogoutAllOthers retains current and revokes both same-app and other-app sessions.
	if err := s.LogoutAllOthers(ctx, security, revokeRequest(4)); err != nil {
		t.Fatalf("LogoutAllOthers failed: %v", err)
	}
	for _, root := range h.state.SessionRoots {
		if root.Revoked != (root.Binding.SessionID != "session-1") {
			t.Fatalf("LogoutAllOthers wrong session state: %s revoked=%v", root.Binding.SessionID, root.Revoked)
		}
	}

	// After revoking the current session, AllSessions fails closed with ErrSessionInactive.
	if err := s.RevokeApp(ctx, security, "bank", revokeRequest(5)); err != nil {
		t.Fatalf("RevokeApp failed: %v", err)
	}
	if _, err := s.AllSessions(ctx, security, SessionQuery{}); !errors.Is(err, loginstate.ErrSessionInactive) {
		t.Fatalf("inactive current session accepted by AllSessions: %v", err)
	}
}

func TestServiceAdminRevocationAndBoundaries(t *testing.T) {
	ctx := context.Background()
	baseState, m, issuer, _, now := fixture(t)
	system, err := accountsystem.New(accountsystem.Config{Name: "user", Authenticators: []authn.Authenticator{serviceTestAuthenticator{}}})
	if err != nil {
		t.Fatal(err)
	}
	adminPrincipal, err := system.Principal(baseState.Scope.TenantID, "admin-1")
	if err != nil {
		t.Fatal(err)
	}
	targetPrincipal, err := system.Principal(baseState.Scope.TenantID, "user-2")
	if err != nil {
		t.Fatal(err)
	}
	makeHost := func(p authn.Principal) *atomicLoginHost {
		st, _, _, _, _ := fixture(t)
		st.Scope.SubjectID = p.ID
		st.Security.Scope = st.Scope
		st.Proof.Scope = st.Scope
		st.Policy.Rules[0].Limit = 10
		return newHost(st, now)
	}
	adminHost := makeHost(adminPrincipal)
	targetHost := makeHost(targetPrincipal)
	hosts := map[loginstate.Scope]*atomicLoginHost{
		adminHost.state.Scope:  adminHost,
		targetHost.state.Scope: targetHost,
	}

	// Route commits to the host owning the plan's scope.
	routerCommitter := commitFunc(func(ctx context.Context, p Plan) (loginstate.CommitReceipt, error) {
		h, ok := hosts[p.Metadata.Scope]
		if !ok {
			return loginstate.CommitReceipt{}, loginstate.ErrBindingInvalid
		}
		return h.CommitLifecycle(ctx, p)
	})

	grantManage := true
	grantSelf := false
	mutateAuth := func(*RevocationAuthority) {}

	deps := LoginDependencies{Issuer: issuer, Refresh: m, Committer: routerCommitter, Clock: func() time.Time { return now }}
	svc, err := NewService(ServiceConfig{
		AccountSystem: system,
		Issuer:        baseState.Scope.Issuer,
		AppID:         "bank",
		ClientID:      "ios",
		Dependencies:  deps,
		Snapshots: SnapshotProviderFunc(func(_ context.Context, q SnapshotQuery) (ServiceSnapshot, error) {
			h, ok := hosts[q.Scope]
			if !ok {
				return ServiceSnapshot{}, loginstate.ErrBindingInvalid
			}
			// Admin revocation queries leave ClientID empty and pass intent.AppID (or "" for subject-wide).
			if q.ClientID != "" && (q.AppID != "bank" || q.ClientID != "ios") {
				return ServiceSnapshot{}, loginstate.ErrBindingInvalid
			}
			st := h.load(q.ProofID)
			if q.ClientID == "" {
				st.Security.AppID = q.AppID
				st.Security.ClientID = ""
			}
			return ServiceSnapshot{State: st, ClientType: "public"}, nil
		}),
		Authorities: RevocationAuthorityProviderFunc(func(_ context.Context, _ authn.SecurityContext, intent RevocationIntent) (RevocationAuthority, error) {
			h, ok := hosts[intent.Target]
			if !ok {
				return RevocationAuthority{}, loginstate.ErrBindingInvalid
			}
			a := RevocationAuthority{
				ID:        "admin-auth",
				Version:   1,
				Actor:     intent.Actor,
				Target:    intent.Target,
				Self:      grantSelf,
				Manage:    grantManage,
				ExpiresAt: now.Add(time.Hour),
			}
			mutateAuth(&a)
			h.authorities[a.ID] = a
			return a, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Log in admin and target (target has 2 sessions in "bank" and 1 in "reports").
	if _, err := svc.Login(ctx, adminPrincipal, "proof", serviceRequest(1)); err != nil {
		t.Fatal(err)
	}
	adminSec := serviceSecurity(t, adminHost, adminPrincipal, "jwt-1", now)

	if _, err := svc.Login(ctx, targetPrincipal, "proof", serviceRequest(2)); err != nil {
		t.Fatal(err)
	}
	targetHost.addProof("t-bank-2")
	if _, err := svc.Login(ctx, targetPrincipal, "t-bank-2", serviceRequest(3)); err != nil {
		t.Fatal(err)
	}
	targetHost.state.Security.AppID = "reports"
	targetHost.addProof("t-reports-1")
	rp := targetHost.proofs["t-reports-1"]
	rp.AppID = "reports"
	targetHost.proofs[rp.ID] = rp
	if _, err := Login(ctx, targetHost.load("t-reports-1"), request(4), deps); err != nil {
		t.Fatal(err)
	}
	targetHost.state.Security.AppID = "bank"

	// 1. Negative security boundaries MUST fail closed before mutating target.
	// 1a. Manage=false with Self=true cannot bypass admin revocation (even on self).
	grantManage, grantSelf = false, true
	if err := svc.RevokeUserSession(ctx, adminSec, targetPrincipal, "bank", "session-2", revokeRequest(10)); !errors.Is(err, loginstate.ErrBindingInvalid) {
		t.Fatalf("Manage=false accepted for target: %v", err)
	}
	if err := svc.RevokeUserSession(ctx, adminSec, adminPrincipal, "bank", "session-1", revokeRequest(11)); !errors.Is(err, loginstate.ErrBindingInvalid) {
		t.Fatalf("Self=true bypassed Manage=true on admin method: %v", err)
	}

	// 1b. Cross-tenant target rejected.
	grantManage, grantSelf = true, false
	otherTenantTarget := targetPrincipal
	otherTenantTarget.TenantID = "other-tenant"
	if err := svc.RevokeUserApp(ctx, adminSec, otherTenantTarget, "bank", revokeRequest(12)); !errors.Is(err, loginstate.ErrBindingInvalid) {
		t.Fatalf("cross-tenant admin revoke accepted: %v", err)
	}

	// 1c. Cross-account-system target rejected.
	foreignSystemID, _ := accountsystem.SubjectID("admin", "user-2")
	otherSystemTarget := targetPrincipal
	otherSystemTarget.ID = foreignSystemID
	if err := svc.RevokeUserAll(ctx, adminSec, otherSystemTarget, RevokeSubjectRequest{RevokeRequest: revokeRequest(13), Freeze: true}); err == nil {
		t.Fatal("cross-account-system admin revoke accepted")
	}

	// 1d. Authority Actor/Target mismatch rejected.
	mutateAuth = func(a *RevocationAuthority) { a.Actor.SubjectID = "other" }
	if err := svc.RevokeUserApp(ctx, adminSec, targetPrincipal, "bank", revokeRequest(14)); !errors.Is(err, loginstate.ErrBindingInvalid) {
		t.Fatalf("mismatched actor authority accepted: %v", err)
	}
	mutateAuth = func(a *RevocationAuthority) { a.Target.SubjectID = "other" }
	if err := svc.RevokeUserApp(ctx, adminSec, targetPrincipal, "bank", revokeRequest(15)); !errors.Is(err, loginstate.ErrBindingInvalid) {
		t.Fatalf("mismatched target authority accepted: %v", err)
	}
	mutateAuth = func(*RevocationAuthority) {}

	// 2. Authorized admin RevokeUserSession kicks only the specified session.
	if err := svc.RevokeUserSession(ctx, adminSec, targetPrincipal, "bank", "session-2", revokeRequest(20)); err != nil {
		t.Fatalf("RevokeUserSession failed: %v", err)
	}
	for _, r := range targetHost.state.SessionRoots {
		if r.Revoked != (r.Binding.SessionID == "session-2") {
			t.Fatalf("RevokeUserSession wrong target state: %s revoked=%v", r.Binding.SessionID, r.Revoked)
		}
	}

	// 3. Authorized admin RevokeUserApp kicks remaining "bank" sessions, leaves "reports" active, AuthVersion untouched.
	if err := svc.RevokeUserApp(ctx, adminSec, targetPrincipal, "bank", revokeRequest(21)); err != nil {
		t.Fatalf("RevokeUserApp failed: %v", err)
	}
	if targetHost.state.Security.AuthVersion != 1 || !targetHost.state.Security.AccountEnabled {
		t.Fatalf("RevokeUserApp mutated account security: %+v", targetHost.state.Security)
	}
	for _, r := range targetHost.state.SessionRoots {
		if r.Revoked != (r.Binding.AppID == "bank") {
			t.Fatalf("RevokeUserApp wrong app state: %s (%s) revoked=%v", r.Binding.SessionID, r.Binding.AppID, r.Revoked)
		}
	}

	// 4. Authorized admin RevokeUserAll with Freeze=true revokes all apps, advances AuthVersion, and freezes target.
	if err := svc.RevokeUserAll(ctx, adminSec, targetPrincipal, RevokeSubjectRequest{RevokeRequest: revokeRequest(22), Freeze: true}); err != nil {
		t.Fatalf("RevokeUserAll failed: %v", err)
	}
	assertChainRevoked(t, targetHost)
	if targetHost.state.Security.AuthVersion != 2 || targetHost.state.Security.AccountEnabled {
		t.Fatalf("RevokeUserAll did not advance barrier or freeze: %+v", targetHost.state.Security)
	}
	// Admin's own session must remain untouched!
	if adminHost.state.SessionRoots[0].Revoked || !adminHost.state.Security.AccountEnabled {
		t.Fatal("admin session was affected by revoking target")
	}
}

func TestServiceAdminRevocationDecoupledFromAdminClient(t *testing.T) {
	ctx := context.Background()
	baseState, m, issuer, _, now := fixture(t)
	system, err := accountsystem.New(accountsystem.Config{Name: "user", Authenticators: []authn.Authenticator{serviceTestAuthenticator{}}})
	if err != nil {
		t.Fatal(err)
	}
	adminPrincipal, err := system.Principal(baseState.Scope.TenantID, "admin-1")
	if err != nil {
		t.Fatal(err)
	}
	targetPrincipal, err := system.Principal(baseState.Scope.TenantID, "employee-1")
	if err != nil {
		t.Fatal(err)
	}

	// Admin operates on AppID="admin", ClientID="admin-web".
	adminSt, _, _, _, _ := fixture(t)
	adminSt.Scope.SubjectID = adminPrincipal.ID
	adminSt.Security.Scope = adminSt.Scope
	adminSt.Security.AppID = "admin"
	adminSt.Security.ClientID = "admin-web"
	adminSt.Proof.Scope = adminSt.Scope
	adminSt.Proof.AppID = "admin"
	adminSt.Proof.ClientID = "admin-web"
	adminSt.Policy.Rules[0].Limit = 10
	adminHost := newHost(adminSt, now)

	// Target only logs into AppID="portal", ClientID="portal-web".
	targetSt, _, _, _, _ := fixture(t)
	targetSt.Scope.SubjectID = targetPrincipal.ID
	targetSt.Security.Scope = targetSt.Scope
	targetSt.Security.AppID = "portal"
	targetSt.Security.ClientID = "portal-web"
	targetSt.Proof.Scope = targetSt.Scope
	targetSt.Proof.AppID = "portal"
	targetSt.Proof.ClientID = "portal-web"
	targetSt.Policy.Rules[0].Limit = 10
	targetHost := newHost(targetSt, now)

	hosts := map[loginstate.Scope]*atomicLoginHost{
		adminHost.state.Scope:  adminHost,
		targetHost.state.Scope: targetHost,
	}
	routerCommitter := commitFunc(func(ctx context.Context, p Plan) (loginstate.CommitReceipt, error) {
		h, ok := hosts[p.Metadata.Scope]
		if !ok {
			return loginstate.CommitReceipt{}, loginstate.ErrBindingInvalid
		}
		return h.CommitLifecycle(ctx, p)
	})
	deps := LoginDependencies{Issuer: issuer, Refresh: m, Committer: routerCommitter, Clock: func() time.Time { return now }}

	var lastAdminQuery SnapshotQuery
	adminSvc, err := NewService(ServiceConfig{
		AccountSystem: system,
		Issuer:        baseState.Scope.Issuer,
		AppID:         "admin",
		ClientID:      "admin-web",
		Dependencies:  deps,
		Snapshots: SnapshotProviderFunc(func(_ context.Context, q SnapshotQuery) (ServiceSnapshot, error) {
			h, ok := hosts[q.Scope]
			if !ok {
				return ServiceSnapshot{}, loginstate.ErrBindingInvalid
			}
			st := h.load(q.ProofID)
			if q.ClientID == "" {
				lastAdminQuery = q
				// Simulate a host returning account-level snapshot without admin client fields.
				st.Security.AppID = q.AppID
				st.Security.ClientID = ""
			}
			return ServiceSnapshot{State: st, ClientType: "public"}, nil
		}),
		Authorities: RevocationAuthorityProviderFunc(func(_ context.Context, _ authn.SecurityContext, intent RevocationIntent) (RevocationAuthority, error) {
			h := hosts[intent.Target]
			a := RevocationAuthority{ID: "admin-auth", Version: 1, Actor: intent.Actor, Target: intent.Target, Manage: true, ExpiresAt: now.Add(time.Hour)}
			h.authorities[a.ID] = a
			return a, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := adminSvc.Login(ctx, adminPrincipal, "proof", serviceRequest(1)); err != nil {
		t.Fatal(err)
	}
	adminSec := serviceSecurity(t, adminHost, adminPrincipal, "jwt-1", now)

	// Log target into "portal" twice.
	if _, err := Login(ctx, targetHost.load("proof"), request(2), deps); err != nil {
		t.Fatal(err)
	}
	targetHost.addProof("portal-2")
	p2 := targetHost.proofs["portal-2"]
	p2.AppID, p2.ClientID = "portal", "portal-web"
	targetHost.proofs[p2.ID] = p2
	if _, err := Login(ctx, targetHost.load("portal-2"), request(3), deps); err != nil {
		t.Fatal(err)
	}

	// 1. RevokeUserSession on target's portal session from admin/admin-web Service.
	if err := adminSvc.RevokeUserSession(ctx, adminSec, targetPrincipal, "portal", "session-2", revokeRequest(10)); err != nil {
		t.Fatalf("RevokeUserSession across apps failed: %v", err)
	}
	if lastAdminQuery.AppID != "portal" || lastAdminQuery.ClientID != "" {
		t.Fatalf("unexpected admin query: %+v", lastAdminQuery)
	}
	if !targetHost.state.SessionRoots[0].Revoked || targetHost.state.SessionRoots[1].Revoked {
		t.Fatalf("wrong target sessions after RevokeUserSession: %+v", targetHost.state.SessionRoots)
	}

	// 2. RevokeUserApp on target's portal app.
	if err := adminSvc.RevokeUserApp(ctx, adminSec, targetPrincipal, "portal", revokeRequest(11)); err != nil {
		t.Fatalf("RevokeUserApp across apps failed: %v", err)
	}
	if lastAdminQuery.AppID != "portal" || lastAdminQuery.ClientID != "" {
		t.Fatalf("unexpected admin query for RevokeUserApp: %+v", lastAdminQuery)
	}
	assertChainRevoked(t, targetHost)
	if targetHost.state.Security.AuthVersion != 1 || !targetHost.state.Security.AccountEnabled {
		t.Fatalf("RevokeUserApp should not advance barrier or freeze: %+v", targetHost.state.Security)
	}

	// 3. RevokeUserAll with Freeze=true queries with empty AppID and ClientID.
	if err := adminSvc.RevokeUserAll(ctx, adminSec, targetPrincipal, RevokeSubjectRequest{RevokeRequest: revokeRequest(12), Freeze: true}); err != nil {
		t.Fatalf("RevokeUserAll freeze failed: %v", err)
	}
	if lastAdminQuery.AppID != "" || lastAdminQuery.ClientID != "" {
		t.Fatalf("unexpected admin query for RevokeUserAll: %+v", lastAdminQuery)
	}
	if targetHost.state.Security.AuthVersion != 2 || targetHost.state.Security.AccountEnabled {
		t.Fatalf("RevokeUserAll did not advance AuthVersion or freeze: %+v", targetHost.state.Security)
	}
}
