package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/logout"
	"github.com/watertreestar/authz-sdk/oauthflow"
)

type verifier struct {
	identity core.TokenIdentity
	err      error
}

func (v verifier) VerifyToken(context.Context, string, string) (core.TokenIdentity, error) {
	return v.identity, v.err
}

type profiles struct{}

func (profiles) UserInfo(context.Context, core.TokenIdentity) (map[string]any, error) {
	return map[string]any{"sub": "evil", "email": "a@example.com", "name": "Alice", "password": "secret"}, nil
}
func TestUserInfo(t *testing.T) {
	now := time.Now()
	id := core.TokenIdentity{Subject: authn.Principal{Type: authn.PrincipalUser, ID: "internal", TenantID: "t"}, Audience: []string{"userinfo"}, Scopes: []string{"openid", "email"}, ExpiresAt: now.Add(time.Hour), AuthenticatedAt: now.Add(-time.Minute), AuthenticationMethods: []string{"pwd"}, AuthenticationAssurance: 1}
	id.Issuer = "https://issuer.example"
	s := UserInfoService{Verifier: verifier{identity: id}, Source: profiles{}, Audience: "userinfo", Issuer: id.Issuer}
	subject, _ := PublicSubject(id.Issuer, "t", "internal")
	got, err := s.Get(context.Background(), "token")
	if err != nil || got["sub"] != subject || got["email"] != "a@example.com" || got["name"] != nil || got["password"] != nil {
		t.Fatalf("%v %v", got, err)
	}
	id.Scopes = nil
	s.Verifier = verifier{identity: id}
	if _, err := s.Get(context.Background(), "token"); err == nil {
		t.Fatal("missing openid")
	}
	id.Scopes = []string{"openid"}
	id.Subject.Type = authn.PrincipalService
	s.Verifier = verifier{identity: id}
	if _, err := s.Get(context.Background(), "token"); err == nil {
		t.Fatal("service userinfo")
	}
}

type backend struct {
	info         TokenInfo
	err, authErr error
}

func (b *backend) Authorize(context.Context, Caller, Operation) error { return b.authErr }
func (b *backend) Introspect(context.Context, Caller, string, string) (TokenInfo, error) {
	return b.info, b.err
}
func (b *backend) Revoke(context.Context, Caller, string, string) error { return b.err }
func TestTokenServices(t *testing.T) {
	b := &backend{info: TokenInfo{Active: true, Subject: "alice", ExpiresAt: time.Now().Add(time.Hour).Unix()}}
	s := TokenService{Backend: b}
	c := Caller{ClientID: "c", TenantID: "t"}
	ctx := context.Background()
	info, err := s.Introspect(ctx, c, "token", "unknown-hint")
	if err != nil || !info.Active {
		t.Fatal(err)
	}
	b.info.Active = false
	info, err = s.Introspect(ctx, c, "token", "")
	data, _ := json.Marshal(info)
	if err != nil || string(data) != `{"active":false}` {
		t.Fatalf("%s %v", data, err)
	}
	b.err = ErrUnknownToken
	if err := s.Revoke(ctx, c, "token", ""); err != nil {
		t.Fatal(err)
	}
	info, err = s.Introspect(ctx, c, "token", "")
	if err != nil || info.Active {
		t.Fatal(err)
	}
	b.err = errors.New("storage unavailable")
	if err := s.Revoke(ctx, c, "token", ""); err == nil {
		t.Fatal("masked outage")
	}
	if _, err := s.Introspect(ctx, c, "token", ""); err == nil {
		t.Fatal("masked outage")
	}
	b.authErr = ErrDenied
	if err := s.Revoke(ctx, c, "token", ""); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if _, err := s.Introspect(ctx, Caller{}, "token", ""); err == nil {
		t.Fatal("unauthenticated")
	}
}

type hints struct{ hint LogoutHint }

func (h hints) VerifyLogoutHint(context.Context, string) (LogoutHint, error) { return h.hint, nil }
func TestLogout(t *testing.T) {
	s := LogoutService{Hints: hints{LogoutHint{ClientID: "c", TenantID: "t", AccountID: "a", SessionID: "s", AppID: "app"}}, Planner: logout.NewPlanner()}
	c := LogoutClient{ClientID: "c", TenantID: "t", PostLogoutRedirectURIs: []string{"https://app.example/done"}}
	req := LogoutRequest{IDTokenHint: "signed", ClientID: "c", PostLogoutRedirectURI: "https://app.example/done", State: "a&b"}
	result, err := s.Plan(context.Background(), c, req)
	if err != nil || len(result.Plan.Effects) != 2 || result.RedirectURI != "https://app.example/done?state=a%26b" {
		t.Fatalf("%+v %v", result, err)
	}
	req.PostLogoutRedirectURI = "https://evil.example/"
	if _, err := s.Plan(context.Background(), c, req); err == nil {
		t.Fatal("open redirect")
	}
	req.PostLogoutRedirectURI = ""
	req.ClientID = "other"
	if _, err := s.Plan(context.Background(), c, req); err == nil {
		t.Fatal("client mismatch")
	}
	c.TenantID = "other"
	if _, err := s.Plan(context.Background(), c, req); err == nil {
		t.Fatal("tenant mismatch")
	}
}
func TestDiscoveryAndProjection(t *testing.T) {
	m, err := NewMetadata("https://issuer.example/tenant", "https://issuer.example/auth", "https://issuer.example/token", "https://issuer.example/keys", []string{"RS256"})
	if err != nil {
		t.Fatal(err)
	}
	u, err := DiscoveryURL(m.Issuer)
	if err != nil || u != "https://issuer.example/tenant/.well-known/openid-configuration" {
		t.Fatal(u, err)
	}
	m.UserInfoEndpoint = "http://insecure"
	if m.Validate() == nil {
		t.Fatal("insecure endpoint")
	}
	for _, issuer := range []string{"http://issuer", "https://issuer/#x", "https://user:password@issuer", "https://issuer/?x=y"} {
		if _, err := DiscoveryURL(issuer); err == nil {
			t.Fatal(issuer)
		}
	}
	intent := oauthflow.TokenIssueIntent{TenantID: "t", ClientID: "c", SubjectID: "a", Scopes: []string{"openid"}, AuthenticatedAt: time.Now(), AuthenticationMethods: []string{"pwd"}, AuthenticationAssurance: 1, Nonce: "n"}
	c, err := IDTokenFromIntent("https://issuer.example", intent, "session", "urn:acr:1")
	if err != nil || c.Nonce != "n" || c.SessionID != "session" {
		t.Fatal(err)
	}
	intent.Scopes = nil
	if _, err := IDTokenFromIntent("https://issuer.example", intent, "", ""); err == nil {
		t.Fatal("non-oidc grant")
	}
}
