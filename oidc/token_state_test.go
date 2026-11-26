package oidc

import (
	"context"
	"errors"
	"github.com/watertreestar/authz-sdk/logout"
	"testing"
	"time"
)

func TestTokenStateIsolationAndFailure(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	sub, _ := PublicSubject("https://issuer.example", "t", "a")
	r := TokenRecord{ID: "one", Issuer: "https://issuer.example", TenantID: "t", ClientID: "client", AccountID: "a", Subject: sub, SessionID: "s1", Kind: AccessToken, IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Hour), Audience: []string{"userinfo"}}
	s, err := TrackToken(TokenState{}, r, "one")
	if err != nil {
		t.Fatal(err)
	}
	r.ID, r.SessionID = "two", "s2"
	s, err = TrackToken(s, r, "two")
	if err != nil {
		t.Fatal(err)
	}
	p, err := logout.NewPlanner().Plan(logout.Request{Scope: logout.ScopeLocal, TenantID: "t", AppID: "app", AccountID: "a", SessionID: "s1"}, "a")
	if err != nil {
		t.Fatal(err)
	}
	n, err := ApplyTokenLogout(s, p)
	if err != nil || !n.Tokens[0].Revoked || n.Tokens[1].Revoked || s.Tokens[0].Revoked {
		t.Fatal("session scope or aliasing", err)
	}
	if _, err := IntrospectToken(n, Caller{TenantID: "t", ClientID: "client"}, "two", now.Add(2*time.Hour)); !errors.Is(err, ErrUnknownToken) {
		t.Fatal("expired")
	}
	store := &closureStore{state: s, fail: true}
	b := StatefulBackend{Store: store, Authorizer: closureAuthorizer{}}
	service := TokenService{Backend: b}
	if err := service.Revoke(context.Background(), Caller{TenantID: "t", ClientID: "client"}, "one", ""); err == nil {
		t.Fatal("masked outage")
	}
	if _, err := service.Introspect(context.Background(), Caller{TenantID: "t", ClientID: "client"}, "one", ""); err == nil {
		t.Fatal("masked outage")
	}
	r.ID = "refresh"
	r.Kind = RefreshToken
	r.FamilyID = "family"
	s, err = TrackToken(s, r, "refresh")
	if err != nil {
		t.Fatal(err)
	}
	s, err = RevokeToken(s, Caller{TenantID: "t", ClientID: "client"}, "refresh")
	if err != nil {
		t.Fatal(err)
	}
	r.ID = "replacement"
	if _, err := TrackToken(s, r, "replacement"); err == nil {
		t.Fatal("revoked family resurrected")
	}
}
