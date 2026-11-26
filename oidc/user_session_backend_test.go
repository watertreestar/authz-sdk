package oidc

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/jose"
	"github.com/watertreestar/authz-sdk/keyring"
)

type testSessionRevoker struct {
	err   error
	calls int
}

func (r *testSessionRevoker) RevokeUserSessionToken(context.Context, Caller, string) error {
	r.calls++
	return r.err
}

func TestStrictUserInfoAndIntrospectionShareOnlineState(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := closureKeys{key: keyring.Key{ID: "key", Issuer: "https://issuer.example", Algorithm: keyring.AlgorithmEdDSA, Status: keyring.StatusActive, NotBefore: now.Add(-time.Minute), SignUntil: now.Add(time.Hour), VerifyUntil: now.Add(2 * time.Hour)}, private: private}
	issuer, err := jose.NewIssuer(jose.IssuerConfig{Issuer: keys.key.Issuer, Algorithm: keyring.AlgorithmEdDSA, Keys: keys, MaxTokenTTL: time.Hour, RequireUserSession: true, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	token, err := issuer.IssueToken(ctx, core.TokenIssueRequest{TTL: time.Minute, Identity: core.TokenIdentity{Subject: authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "t"}, AppID: "app", ClientID: "client", CredentialProfile: loginstate.UserSessionProfile, SessionID: "s", RefreshFamilyID: "f", AuthenticationVersion: 1, Audience: []string{"userinfo"}, Scopes: []string{"openid", "email"}, AuthenticatedAt: now, AuthenticationMethods: []string{"password"}, AuthenticationAssurance: 1}})
	if err != nil {
		t.Fatal(err)
	}
	revoked, outage := false, false
	calls := 0
	resolver := loginstate.ResolverFunc(func(_ context.Context, a loginstate.Access) (loginstate.Snapshot, error) {
		calls++
		if outage {
			return loginstate.Snapshot{}, loginstate.ErrUnavailable
		}
		return loginstate.Snapshot{Token: loginstate.TokenRecord{Access: a, Kind: "access_token", Version: 1}, Session: loginstate.SessionRoot{Binding: a.Binding, Version: 1, PlatformClass: "ios", CreatedAt: now, LastSeenAt: now, AuthenticatedAt: now, ExpiresAt: now.Add(time.Hour), AbsoluteExpiresAt: now.Add(time.Hour), Revoked: revoked}, Family: loginstate.FamilyRoot{Binding: a.Binding, Version: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}, Security: loginstate.SecurityState{Scope: a.Binding.Scope(), AppID: "app", ClientID: "client", AccountEnabled: true, ClientEnabled: true, AppEnabled: true, UserSessionAllowed: true, AuthVersion: 1, AccountVersion: 1, ClientPolicyVersion: 1}}, nil
	})
	config := jose.VerifierConfig{Issuer: keys.key.Issuer, AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA}, Keys: keys, MaxTokenTTL: time.Hour, Clock: func() time.Time { return now }, RequireUserSession: true, LifecycleResolver: resolver}
	verifier, err := jose.NewVerifier(config)
	if err != nil {
		t.Fatal(err)
	}
	revoker := &testSessionRevoker{}
	backend, err := NewUserSessionBackend(verifier, closureAuthorizer{}, revoker)
	if err != nil {
		t.Fatal(err)
	}
	service := TokenService{Backend: backend, Clock: func() time.Time { return now }}
	caller := Caller{TenantID: "t", ClientID: "userinfo"}
	info, err := service.Introspect(ctx, caller, token.Value, "")
	if err != nil || !info.Active || calls != 1 {
		t.Fatal(info, err, calls)
	}
	ui := UserInfoService{Verifier: verifier, Source: profiles{}, Audience: "userinfo", Issuer: keys.key.Issuer, Clock: func() time.Time { return now }}
	if _, err := ui.Get(ctx, token.Value); err != nil || calls != 2 {
		t.Fatal(err, calls)
	}
	if _, err := service.Introspect(ctx, Caller{TenantID: "other", ClientID: "userinfo"}, token.Value, ""); !errors.Is(err, ErrDenied) || calls != 2 {
		t.Fatal("unauthorized query reached state", err)
	}
	revoked = true
	info, err = service.Introspect(ctx, caller, token.Value, "")
	if err != nil || info.Active {
		t.Fatal("revoked introspection", info, err)
	}
	if _, err := ui.Get(ctx, token.Value); err == nil {
		t.Fatal("revoked userinfo accepted")
	}
	outage = true
	if _, err := service.Introspect(ctx, caller, token.Value, ""); !errors.Is(err, jose.ErrTokenStatusUnavailable) {
		t.Fatal("outage hidden as inactive", err)
	}
	if err := service.Revoke(ctx, Caller{TenantID: "t", ClientID: "client"}, token.Value, ""); err != nil || revoker.calls != 1 {
		t.Fatal(err)
	}
	config.RequireUserSession = false
	offline, _ := jose.NewVerifier(config)
	if _, err := NewUserSessionBackend(offline, closureAuthorizer{}, revoker); err == nil {
		t.Fatal("non-strict verifier accepted")
	}
}
