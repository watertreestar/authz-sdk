package oidc

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/jose"
	"github.com/watertreestar/authz-sdk/keyring"
	"github.com/watertreestar/authz-sdk/logout"
	"github.com/watertreestar/authz-sdk/oauthflow"
)

type closureKeys struct {
	key     keyring.Key
	private ed25519.PrivateKey
}

func (k closureKeys) ActiveSigningKey(context.Context, string) (keyring.Key, crypto.Signer, error) {
	return k.key, k.private, nil
}
func (k closureKeys) ResolveVerificationKey(context.Context, string, string, string) (keyring.Key, crypto.PublicKey, error) {
	return k.key, k.private.Public(), nil
}

type closureStore struct {
	state   TokenState
	fail    bool
	session SessionBinding
}

func (s *closureStore) LoadTokens(context.Context) (TokenState, error) {
	if s.fail {
		return TokenState{}, errors.New("outage")
	}
	return s.state.Clone(), nil
}
func (s *closureStore) CommitTokens(_ context.Context, expected uint64, next TokenState) error {
	if s.fail {
		return errors.New("outage")
	}
	if s.state.Version != expected {
		return ErrStateConflict
	}
	s.state = next.Clone()
	return nil
}
func (s *closureStore) LoadSessionBinding(context.Context, string, string) (SessionBinding, error) {
	return s.session, nil
}
func (s *closureStore) CommitLogout(_ context.Context, p logout.Result) error {
	if s.fail {
		return errors.New("transaction failed")
	}
	next, err := ApplyTokenLogout(s.state, p)
	if err != nil {
		return err
	}
	if !s.session.Active {
		return ErrStateConflict
	}
	s.state = next
	s.session.Active = false
	return nil
}

type closureAuthorizer struct{}

func (closureAuthorizer) Authorize(_ context.Context, c Caller, _ Operation) error {
	if c.TenantID != "t" || (c.ClientID != "client" && c.ClientID != "userinfo") {
		return ErrDenied
	}
	return nil
}

func TestAuthorizationTokenStateClosure(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	iss := "https://issuer.example"
	m := oauthflow.NewMachine(oauthflow.WithClock(func() time.Time { return now }))
	client := oauthflow.ClientDefinition{ID: "client", TenantID: "t", AppID: "app", Name: "app", Type: oauthflow.ClientPublic, RedirectURIs: []string{"https://app.example/callback"}, GrantTypes: []oauthflow.GrantType{oauthflow.GrantAuthorizationCode}, AuthenticationMethods: []oauthflow.ClientAuthenticationMethod{oauthflow.AuthMethodNone}, AllowedScopes: []string{"openid", "email"}, AllowedAudiences: []string{"userinfo"}, PKCEPolicy: oauthflow.PKCERequired}
	state, _, err := m.RegisterClient(oauthflow.State{}, client, "admin")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = m.ActivateClient(state, "client", "admin")
	if err != nil {
		t.Fatal(err)
	}
	verifierText := strings.Repeat("v", 43)
	sum := sha256.Sum256([]byte(verifierText))
	req, err := PrepareAuthorization(m, state, AuthorizationPolicy{TenantID: "t", ClientID: "client", Audiences: []string{"userinfo"}}, oauthflow.AuthorizationRequest{ClientID: "client", RedirectURI: "https://app.example/callback", ResponseType: "code", Scopes: []string{"openid", "email"}, State: " state ", Nonce: " nonce ", CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), CodeChallengeMethod: "S256"}, now)
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = m.RequestConsent(state, oauthflow.Consent{ID: "consent", SubjectID: "alice", ExpiresAt: now.Add(time.Hour)}, req, "alice")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = m.ApproveConsent(state, "consent", req.Scopes, req.Audiences, "alice")
	if err != nil {
		t.Fatal(err)
	}
	code := strings.Repeat("c", 32)
	issue := oauthflow.CodeIssueRequest{ID: "code", ConsentID: "consent", SubjectID: "alice", Authorization: req, Authentication: oauthflow.SubjectAuthenticationEvidence{TenantID: "t", SubjectID: "alice", AuthenticatedAt: now.Add(-time.Minute), Methods: []string{"pwd"}, Assurance: 1}, ExpiresAt: now.Add(time.Minute)}
	// Issuance itself enforces requested freshness, even if UI decision was skipped.
	zero := int64(0)
	issue.Authorization.MaxAgeSeconds = &zero
	if _, _, err = m.IssueAuthorizationCode(state, code, issue, "alice"); err == nil {
		t.Fatal("stale max_age=0 issuance")
	}
	issue.Authentication.AuthenticatedAt = now
	state, _, err = m.IssueAuthorizationCode(state, code, issue, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if state.Codes[0].Nonce != " nonce " {
		t.Fatal("nonce modified")
	}
	if req.State != " state " {
		t.Fatal("state modified")
	}
	exchange := oauthflow.CodeExchangeRequest{ExpectedStateVersion: state.Version, TenantID: "t", ClientID: "client", RedirectURI: req.RedirectURI, Code: code, CodeVerifier: verifierText, AuthenticationMethod: oauthflow.AuthMethodNone}
	state, intent, _, err := m.ExchangeAuthorizationCode(state, exchange, "alice")
	if err != nil {
		t.Fatal(err)
	}
	exchange.ExpectedStateVersion = state.Version
	if _, _, _, err = m.ExchangeAuthorizationCode(state, exchange, "alice"); err == nil {
		t.Fatal("code replay")
	}
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	keys := closureKeys{key: keyring.Key{ID: "ed", Issuer: iss, Algorithm: keyring.AlgorithmEdDSA, Status: keyring.StatusActive, NotBefore: now.Add(-time.Hour), SignUntil: now.Add(time.Hour), VerifyUntil: now.Add(2 * time.Hour)}, private: private}
	issuer, err := jose.NewIssuer(jose.IssuerConfig{Issuer: iss, Algorithm: keyring.AlgorithmEdDSA, Keys: keys, MaxTokenTTL: time.Hour, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	store := &closureStore{session: SessionBinding{Issuer: iss, ClientID: "client", TenantID: "t", AccountID: "alice", SessionID: "session", AppID: "app", Active: true, ExpiresAt: now.Add(time.Hour)}}
	backend := StatefulBackend{Store: store, Authorizer: closureAuthorizer{}, Clock: func() time.Time { return now }}
	v, err := jose.NewVerifier(jose.VerifierConfig{Issuer: iss, AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA}, Keys: keys, MaxTokenTTL: time.Hour, Clock: func() time.Time { return now }, StatusValidator: backend})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := oauthflow.AccessTokenIdentity(intent, "app", now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	access, err := issuer.IssueToken(ctx, core.TokenIssueRequest{Identity: identity, TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := IDTokenFromIntent(iss, intent, "session", "urn:acr:1")
	if err != nil {
		t.Fatal(err)
	}
	id, err := issuer.IssueIDToken(ctx, claims, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = v.VerifyIDToken(ctx, id, jose.IDTokenValidation{ClientID: "client", Nonce: " nonce ", MaxAgeSet: true}); err != nil {
		t.Fatal(err)
	}
	sub, _ := PublicSubject(iss, "t", "alice")
	other, _ := PublicSubject(iss, "other-tenant", "alice")
	if sub == other {
		t.Fatal("tenant collision")
	}
	record := TokenRecord{ID: access.Identity.TokenID, Issuer: iss, TenantID: "t", ClientID: "client", AccountID: "alice", Subject: sub, SessionID: "session", FamilyID: "family", Kind: AccessToken, Scopes: identity.Scopes, Audience: identity.Audience, IssuedAt: access.Identity.IssuedAt, NotBefore: access.Identity.NotBefore, ExpiresAt: access.Identity.ExpiresAt}
	store.state, err = TrackToken(store.state, record, access.Value)
	if err != nil {
		t.Fatal(err)
	}
	ui := UserInfoService{Issuer: iss, Audience: "userinfo", Verifier: v, Source: profiles{}, Clock: func() time.Time { return now }}
	info, err := ui.Get(ctx, access.Value)
	if err != nil || info["sub"] != claims.Subject {
		t.Fatalf("userinfo mismatch %v %v", info, err)
	}
	svc := TokenService{Backend: backend, Clock: func() time.Time { return now }}
	caller := Caller{TenantID: "t", ClientID: "client"}
	if got, err := svc.Introspect(ctx, caller, access.Value, ""); err != nil || !got.Active {
		t.Fatal(got, err)
	}
	if _, err := IntrospectToken(store.state, Caller{TenantID: "other", ClientID: "client"}, access.Value, now); !errors.Is(err, ErrUnknownToken) {
		t.Fatal("cross tenant")
	}
	if _, err := RevokeToken(store.state, Caller{TenantID: "t", ClientID: "userinfo"}, access.Value); !errors.Is(err, ErrUnknownToken) {
		t.Fatal("resource revoked client token")
	}
	refresh := record
	refresh.ID = "refresh"
	refresh.Kind = RefreshToken
	store.state, err = TrackToken(store.state, refresh, "high-entropy-refresh-example")
	if err != nil {
		t.Fatal(err)
	}
	// Family revocation invalidates the linked access token in all consumers.
	if err := svc.Revoke(ctx, caller, "high-entropy-refresh-example", "unknown-hint"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyToken(ctx, access.Value, "userinfo"); err == nil {
		t.Fatal("revoked JWT accepted")
	}
	if _, err := ui.Get(ctx, access.Value); err == nil {
		t.Fatal("revoked userinfo accepted")
	}
	inactive, err := svc.Introspect(ctx, caller, access.Value, "")
	data, _ := json.Marshal(inactive)
	if err != nil || string(data) != `{"active":false}` {
		t.Fatal(string(data), err)
	}
	// CAS conflicts propagate rather than reporting a successful revocation.
	if err := store.CommitTokens(ctx, 0, TokenState{}); !errors.Is(err, ErrStateConflict) {
		t.Fatal(err)
	}
	hints := BoundLogoutHintVerifier{Verifier: v, Sessions: store, Issuer: iss, ClientID: "client", Nonce: " nonce ", Clock: func() time.Time { return now }}
	out := LogoutService{Hints: hints, Planner: logout.NewPlanner(logout.WithClock(func() time.Time { return now }))}
	logoutReq := LogoutRequest{IDTokenHint: id, PostLogoutRedirectURI: "https://app.example/done", State: " a&b "}
	logoutClient := LogoutClient{ClientID: "client", TenantID: "t", PostLogoutRedirectURIs: []string{logoutReq.PostLogoutRedirectURI}}
	store.fail = true
	if redirect, err := out.Complete(ctx, logoutClient, logoutReq, store); err == nil || redirect != "" || !store.session.Active {
		t.Fatal("redirect before commit")
	}
	store.fail = false
	if redirect, err := out.Complete(ctx, logoutClient, logoutReq, store); err != nil || redirect == "" || store.session.Active {
		t.Fatal(redirect, err)
	}
	if _, err := hints.VerifyLogoutHint(ctx, id); err == nil {
		t.Fatal("inactive session binding accepted")
	}
}
