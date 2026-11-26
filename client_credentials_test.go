package authz

import (
	"context"
	"errors"
	authn "github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/lifetime"
	"testing"
	"time"
)

type fakeClientCredentialVerifier struct {
	client Client
	err    error
}

func (v fakeClientCredentialVerifier) VerifyClientCredential(context.Context, ClientCredential) (Client, error) {
	return v.client, v.err
}

type fakeTokenIssuer struct {
	request TokenIssueRequest
	err     error
}

func (i *fakeTokenIssuer) IssueToken(_ context.Context, request TokenIssueRequest) (IssuedToken, error) {
	i.request = request
	if i.err != nil {
		return IssuedToken{}, i.err
	}
	return IssuedToken{Value: "token", Identity: request.Identity}, nil
}

func TestClientCredentialsService(t *testing.T) {
	registry := newOrderRegistry(t)
	ttl := 10 * time.Minute
	issuer := &fakeTokenIssuer{}
	service, err := NewClientCredentialsService(registry, fakeClientCredentialVerifier{client: Client{ID: "svc", TenantID: "t1", Enabled: true, GrantedScopes: []string{"order:cancel"}, AllowedAudiences: []string{"orders"}}}, issuer, lifetime.Policy{AccessTokenTTL: &ttl})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	service.now = func() time.Time { return now }
	issued, err := service.Exchange(context.Background(), AccessTokenRequest{Credential: ClientCredential{ClientID: "svc", Type: "secret", Value: "hidden"}, Audience: "orders", Scopes: []string{"order:read"}})
	if err != nil {
		t.Fatal(err)
	}
	if issued.Value != "token" || issuer.request.TTL != ttl || issued.Identity.Subject.Type != authn.PrincipalService || issued.Identity.Subject.ID != "svc" || len(issued.Identity.Scopes) != 1 || issued.Identity.ExpiresAt != now.Add(ttl) {
		t.Fatalf("issued=%#v request=%#v", issued, issuer.request)
	}
}

func TestClientCredentialsServiceUsesJWTSecondPrecision(t *testing.T) {
	registry := newOrderRegistry(t)
	ttl := 10 * time.Minute
	issuer := &fakeTokenIssuer{}
	service, err := NewClientCredentialsService(registry, fakeClientCredentialVerifier{client: Client{ID: "svc", TenantID: "t1", Enabled: true, GrantedScopes: []string{"order:read"}, AllowedAudiences: []string{"orders"}}}, issuer, lifetime.Policy{AccessTokenTTL: &ttl})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 987_654_321)
	service.now = func() time.Time { return now }
	if _, err := service.Exchange(context.Background(), AccessTokenRequest{Audience: "orders", Scopes: []string{"order:read"}}); err != nil {
		t.Fatal(err)
	}
	want := now.UTC().Truncate(time.Second)
	if !issuer.request.Identity.AuthenticatedAt.Equal(want) || !issuer.request.Identity.ExpiresAt.Equal(want.Add(ttl)) {
		t.Fatalf("identity times=%#v want authenticated_at=%v", issuer.request.Identity, want)
	}
}

func TestClientCredentialsServiceRejectsInvalidCredentialAndScope(t *testing.T) {
	registry := newOrderRegistry(t)
	ttl := time.Minute
	for _, tt := range []struct {
		name     string
		verifier fakeClientCredentialVerifier
		scopes   []string
		want     error
	}{
		{name: "credential", verifier: fakeClientCredentialVerifier{err: errors.New("bad secret")}, want: ErrInvalidClientCredentials},
		{name: "scope", verifier: fakeClientCredentialVerifier{client: Client{ID: "svc", Enabled: true, GrantedScopes: []string{"order:read"}, AllowedAudiences: []string{"orders"}}}, scopes: []string{"order:cancel"}, want: ErrScopeNotGranted},
	} {
		t.Run(tt.name, func(t *testing.T) {
			service, _ := NewClientCredentialsService(registry, tt.verifier, &fakeTokenIssuer{}, lifetime.Policy{AccessTokenTTL: &ttl})
			_, err := service.Exchange(context.Background(), AccessTokenRequest{Audience: "orders", Scopes: tt.scopes})
			if !errors.Is(err, tt.want) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestMergeIssuedIdentity(t *testing.T) {
	base := TokenIdentity{AuthenticatedAt: time.Unix(1700000000, 0), AuthenticationMethods: []string{"password"}, AuthenticationAssurance: 1, Subject: authn.Principal{Type: authn.PrincipalService, ID: "svc", TenantID: "t1"}, ExpiresAt: time.Now().Add(time.Hour)}
	merged, err := mergeIssuedIdentity(base, TokenIdentity{Issuer: "issuer", TokenID: "jti", IssuedAt: time.Now(), NotBefore: time.Now(), ExpiresAt: base.ExpiresAt.Add(-time.Minute), AuthenticationVersion: 2})
	if err != nil || merged.Subject.ID != "svc" || merged.TokenID != "jti" || merged.AuthenticationVersion != 2 {
		t.Fatalf("merged = %#v, %v", merged, err)
	}
	changed := TokenIdentity{AuthenticatedAt: time.Unix(1700000000, 0), AuthenticationMethods: []string{"password"}, AuthenticationAssurance: 1, Subject: authn.Principal{Type: authn.PrincipalService, ID: "other", TenantID: "t1"}}
	if _, err := mergeIssuedIdentity(base, changed); !errors.Is(err, ErrTokenIssuance) {
		t.Fatalf("changed subject = %v", err)
	}
	if _, err := mergeIssuedIdentity(base, TokenIdentity{ExpiresAt: base.ExpiresAt.Add(time.Second)}); !errors.Is(err, ErrTokenIssuance) {
		t.Fatalf("extended lifetime = %v", err)
	}
	protected := TokenIdentity{
		Subject: authn.Principal{Type: authn.PrincipalUser, ID: "u1", TenantID: "t1"},
		Scopes:  []string{"order:read"}, Audience: []string{"orders"}, AppID: "pc",
		DelegationID: "d1", AuthenticatedAt: time.Unix(1_800_000_000, 0),
		AuthenticationMethods: []string{"password", "totp"}, AuthenticationAssurance: 2,
		ExpiresAt: time.Now().Add(time.Hour),
	}
	changedBoundary := protected
	changedBoundary.AuthenticationAssurance = 3
	if _, err := mergeIssuedIdentity(protected, changedBoundary); !errors.Is(err, ErrTokenIssuance) {
		t.Fatalf("expanded authentication evidence = %v", err)
	}
	changedBoundary = protected
	changedBoundary.Scopes = []string{"*"}
	if _, err := mergeIssuedIdentity(protected, changedBoundary); !errors.Is(err, ErrTokenIssuance) {
		t.Fatalf("expanded scopes = %v", err)
	}
}
