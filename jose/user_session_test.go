package jose

import (
	"context"
	"errors"
	"testing"
	"time"

	root "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/keyring"
)

func TestUserSessionRoundTripOnlineAndContext(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	keys := edProvider(t, now)
	i := identity(now)
	i.Subject.Actor = nil
	i.CredentialProfile = loginstate.UserSessionProfile
	i.SessionID = "session"
	i.RefreshFamilyID = "family"
	i.AppID = "bank"
	i.ClientID = "ios"
	issuer, err := NewIssuer(IssuerConfig{Issuer: keys.metadata.Issuer, Algorithm: keyring.AlgorithmEdDSA, Keys: keys, MaxTokenTTL: time.Hour, RequireUserSession: true, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	token, err := issuer.IssueToken(ctx, root.TokenIssueRequest{Identity: i, TTL: 5 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	expected := userAccess(token.Identity)
	tracked, err := FinalizeUserAccess(expected, token)
	if err != nil || tracked.Digest == "" {
		t.Fatal("finalize failed", err)
	}
	changed := token
	changed.Identity.SessionID = "substituted"
	if _, err := FinalizeUserAccess(expected, changed); err == nil {
		t.Fatal("issuer replacement accepted")
	}
	changed = token
	changed.Identity.Scopes = []string{"write"}
	if _, err := FinalizeUserAccess(expected, changed); err == nil {
		t.Fatal("scope replacement accepted")
	}
	calls := 0
	revoked := false
	unavailable := false
	resolver := loginstate.ResolverFunc(func(_ context.Context, a loginstate.Access) (loginstate.Snapshot, error) {
		calls++
		if unavailable {
			return loginstate.Snapshot{}, loginstate.ErrUnavailable
		}
		return loginstate.Snapshot{Token: loginstate.TokenRecord{Access: a.Clone(), Kind: "access_token", Version: 1}, Session: loginstate.SessionRoot{Binding: a.Binding, Version: 1, PlatformClass: "ios", CreatedAt: now, LastSeenAt: now, AuthenticatedAt: now, ExpiresAt: now.Add(time.Hour), AbsoluteExpiresAt: now.Add(time.Hour), Revoked: revoked}, Family: loginstate.FamilyRoot{Binding: a.Binding, Version: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}, Security: loginstate.SecurityState{Scope: a.Binding.Scope(), AppID: a.Binding.AppID, ClientID: a.Binding.ClientID, AccountEnabled: true, ClientEnabled: true, AppEnabled: true, UserSessionAllowed: true, AuthVersion: a.Binding.AuthVersion, AccountVersion: 1, ClientPolicyVersion: 1}}, nil
	})
	config := VerifierConfig{Issuer: keys.metadata.Issuer, AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA}, Keys: keys, MaxTokenTTL: time.Hour, Clock: func() time.Time { return now }, RequireUserSession: true, LifecycleResolver: resolver}
	verifier, err := NewVerifier(config)
	if err != nil {
		t.Fatal(err)
	}
	got, err := verifier.VerifyToken(ctx, token.Value, "orders")
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || got.SessionID != "session" || got.RefreshFamilyID != "family" || got.Lifecycle == nil {
		t.Fatal("lost binding or duplicate read")
	}
	adapter, _ := root.NewTokenAuthnAdapter(verifier, root.WithTokenAuthnClock(func() time.Time { return now }))
	authenticator, _ := authn.NewBearerAuthenticator(adapter)
	result := authenticator.Authenticate(ctx, authn.AuthRequest{ExpectedAudience: "orders", Credentials: []authn.Credential{{Kind: authn.CredentialBearer, Value: token.Value}}})
	if result.Status != authn.AuthAuthenticated || result.SecurityContext.Credential.SessionID != "session" || result.SecurityContext.Credential.Lifecycle == nil {
		t.Fatal(result)
	}
	cloned := result.SecurityContext.Clone()
	cloned.Credential.Lifecycle.Binding.SessionID = "other"
	if result.SecurityContext.Credential.Lifecycle.Binding.SessionID != "session" {
		t.Fatal("shared fence")
	}
	revoked = true
	if _, err := verifier.VerifyToken(ctx, token.Value, "orders"); !errors.Is(err, ErrTokenRejected) {
		t.Fatal("revoked session accepted", err)
	}
	revoked = false
	unavailable = true
	if _, err := verifier.VerifyToken(ctx, token.Value, "orders"); !errors.Is(err, ErrTokenStatusUnavailable) {
		t.Fatal("unavailable downgraded", err)
	}
	result = authenticator.Authenticate(ctx, authn.AuthRequest{ExpectedAudience: "orders", Credentials: []authn.Credential{{Kind: authn.CredentialBearer, Value: token.Value}}})
	if !errors.Is(result.Err, ErrTokenStatusUnavailable) {
		t.Fatal("bearer lost unavailable class", result.Err)
	}
	config.LifecycleResolver = nil
	if _, err := NewVerifier(config); err == nil {
		t.Fatal("missing provider accepted")
	}
	config.RequireUserSession = false
	offline, err := NewVerifier(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := offline.VerifyToken(ctx, token.Value, "orders"); err == nil {
		t.Fatal("profile accepted offline")
	}
	// A legacy token, even with a valid signature, cannot select an offline path
	// on an explicitly strict server endpoint.
	oldIssuer, _ := newPair(t, keys, &now, time.Hour, time.Hour, nil)
	legacy := identity(now)
	legacy.Subject.Actor = nil
	old, err := oldIssuer.IssueToken(ctx, root.TokenIssueRequest{Identity: legacy, TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.VerifyToken(ctx, old.Value, "orders"); err == nil {
		t.Fatal("profile stripping downgraded")
	}
	for _, mutate := range []func(*root.TokenIdentity){func(i *root.TokenIdentity) { i.CredentialProfile = "" }, func(i *root.TokenIdentity) { i.SessionID = "" }, func(i *root.TokenIdentity) { i.RefreshFamilyID = "" }, func(i *root.TokenIdentity) { i.AuthenticationVersion = 0 }, func(i *root.TokenIdentity) { i.AppGrantID = "grant" }} {
		candidate := i
		mutate(&candidate)
		if _, err := issuer.IssueToken(ctx, root.TokenIssueRequest{Identity: candidate, TTL: time.Minute}); err == nil {
			t.Fatal("incomplete/mixed profile issued")
		}
	}
}
