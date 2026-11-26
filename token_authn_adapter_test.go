package authz

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/authn"
)

type fakeTokenVerifier struct {
	identity TokenIdentity
	err      error
	token    string
	audience string
}

func (v *fakeTokenVerifier) VerifyToken(_ context.Context, rawToken, expectedAudience string) (TokenIdentity, error) {
	v.token = rawToken
	v.audience = expectedAudience
	return v.identity, v.err
}

func TestTokenAuthnAdapter(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	actor := authn.Principal{Type: authn.PrincipalService, ID: "gateway", TenantID: "t1"}
	verifier := &fakeTokenVerifier{identity: TokenIdentity{AuthenticatedAt: time.Unix(1700000000, 0), AuthenticationMethods: []string{"password"}, AuthenticationAssurance: 1,
		Subject: authn.Principal{Type: authn.PrincipalUser, ID: "u1", TenantID: "t1", Actor: &actor},
		Scopes:  []string{"order:read"}, Audience: []string{"orders"}, Issuer: "issuer", TokenID: "jti", ExpiresAt: now.Add(time.Minute),
	}}
	adapter, err := NewTokenAuthnAdapter(verifier, WithTokenAuthnClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	identity, err := adapter.VerifyBearer(context.Background(), "raw", "orders")
	if err != nil {
		t.Fatal(err)
	}
	if verifier.token != "raw" || verifier.audience != "orders" {
		t.Fatalf("verification input = %q, %q", verifier.token, verifier.audience)
	}
	if identity.Principal.ID != "u1" || identity.Principal.Actor == nil || identity.Principal.Actor.ID != "gateway" {
		t.Fatalf("principal = %#v", identity.Principal)
	}
	if identity.Issuer != "issuer" || identity.TokenID != "jti" || len(identity.Scopes) != 1 {
		t.Fatalf("identity = %#v", identity)
	}
}

func TestTokenAuthnAdapterMapsServiceIdentity(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	verifier := &fakeTokenVerifier{identity: TokenIdentity{AuthenticatedAt: time.Unix(1700000000, 0), AuthenticationMethods: []string{"password"}, AuthenticationAssurance: 1,
		Subject:  authn.Principal{Type: authn.PrincipalService, ID: "worker", TenantID: "t1"},
		Audience: []string{"orders"}, ExpiresAt: now.Add(time.Minute),
	}}
	adapter, err := NewTokenAuthnAdapter(verifier, WithTokenAuthnClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	identity, err := adapter.VerifyBearer(context.Background(), "raw", "orders")
	if err != nil {
		t.Fatal(err)
	}
	if identity.Principal.Type != authn.PrincipalService || identity.Principal.ID != "worker" {
		t.Fatalf("principal = %#v", identity.Principal)
	}
}

func TestTokenAuthnAdapterRejectsExpiredAndVerifierErrors(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for _, tt := range []struct {
		name     string
		verifier *fakeTokenVerifier
	}{
		{name: "expired", verifier: &fakeTokenVerifier{identity: TokenIdentity{AuthenticatedAt: time.Unix(1700000000, 0), AuthenticationMethods: []string{"password"}, AuthenticationAssurance: 1, Subject: authn.Principal{Type: authn.PrincipalService, ID: "svc"}, Audience: []string{"orders"}, ExpiresAt: now}}},
		{name: "audience", verifier: &fakeTokenVerifier{identity: TokenIdentity{AuthenticatedAt: time.Unix(1700000000, 0), AuthenticationMethods: []string{"password"}, AuthenticationAssurance: 1, Subject: authn.Principal{Type: authn.PrincipalService, ID: "svc"}, Audience: []string{"other"}, ExpiresAt: now.Add(time.Minute)}}},
		{name: "verifier", verifier: &fakeTokenVerifier{err: errors.New("down")}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			adapter, err := NewTokenAuthnAdapter(tt.verifier, WithTokenAuthnClock(func() time.Time { return now }))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := adapter.VerifyBearer(context.Background(), "raw", "orders"); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}
