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
