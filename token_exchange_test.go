package authz

import (
	"context"
	"errors"
	"testing"
	"time"

	"authz-sdk/authn/lifetime"
)

type fakeDelegationValidator struct {
	approval DelegationApproval
	err      error
}

func (v fakeDelegationValidator) ValidateDelegation(context.Context, Subject, Subject, string, []string) (DelegationApproval, error) {
	return v.approval, v.err
}

func TestTokenExchangeCapsScopesLifetimeAndPreservesActor(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	verifier := &fakeTokenVerifier{identity: TokenIdentity{Subject: Subject{Type: SubjectUser, ID: "u1", TenantID: "t1"}, Scopes: []string{"order:read", "order:cancel"}, Audience: []string{"gateway"}, ExpiresAt: now.Add(5 * time.Minute)}}
	issuer := &fakeTokenIssuer{}
	policyTTL := 15 * time.Minute
	service, err := NewTokenExchangeService(verifier, issuer, fakeDelegationValidator{approval: DelegationApproval{ID: "d1", Scopes: []string{"order:read"}, ExpiresAt: now.Add(2 * time.Minute)}}, lifetime.Policy{AccessTokenTTL: &policyTTL})
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return now }
	issued, err := service.Exchange(context.Background(), TokenExchangeRequest{SubjectToken: "source", SourceAudience: "gateway", TargetAudience: "orders", Actor: Subject{Type: SubjectService, ID: "gateway", TenantID: "t1"}, Scopes: []string{"order:read"}})
	if err != nil {
		t.Fatal(err)
	}
	if issuer.request.TTL != 2*time.Minute || issued.Identity.Subject.Actor == nil || issued.Identity.Subject.Actor.ID != "gateway" || len(issued.Identity.Scopes) != 1 || issued.Identity.Audience[0] != "orders" {
		t.Fatalf("issued=%#v request=%#v", issued, issuer.request)
	}
}

func TestTokenExchangeRejectsUnsafeDelegation(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	ttl := time.Minute
	identity := TokenIdentity{Subject: Subject{Type: SubjectUser, ID: "u1", TenantID: "t1"}, Scopes: []string{"read"}, Audience: []string{"gateway"}, ExpiresAt: now.Add(time.Hour)}
	for _, tt := range []struct {
		name     string
		actor    Subject
		approval DelegationApproval
		scopes   []string
		want     error
	}{
		{name: "tenant", actor: Subject{Type: SubjectService, ID: "svc", TenantID: "t2"}, approval: DelegationApproval{Scopes: []string{"read"}, ExpiresAt: now.Add(time.Hour)}, scopes: []string{"read"}, want: ErrInvalidTokenIdentity},
		{name: "expired", actor: Subject{Type: SubjectService, ID: "svc", TenantID: "t1"}, approval: DelegationApproval{Scopes: []string{"read"}, ExpiresAt: now}, scopes: []string{"read"}, want: ErrDelegationExpired},
		{name: "scope", actor: Subject{Type: SubjectService, ID: "svc", TenantID: "t1"}, approval: DelegationApproval{Scopes: []string{"other"}, ExpiresAt: now.Add(time.Hour)}, scopes: []string{"read"}, want: ErrDelegationScopeExceeded},
	} {
		t.Run(tt.name, func(t *testing.T) {
			service, _ := NewTokenExchangeService(&fakeTokenVerifier{identity: identity}, &fakeTokenIssuer{}, fakeDelegationValidator{approval: tt.approval}, lifetime.Policy{AccessTokenTTL: &ttl})
			service.now = func() time.Time { return now }
			_, err := service.Exchange(context.Background(), TokenExchangeRequest{SubjectToken: "source", SourceAudience: "gateway", TargetAudience: "orders", Actor: tt.actor, Scopes: tt.scopes})
			if !errors.Is(err, tt.want) {
				t.Fatalf("error=%v want=%v", err, tt.want)
			}
		})
	}
}

func TestTokenExchangeRequiresDelegationValidator(t *testing.T) {
	if _, err := NewTokenExchangeService(&fakeTokenVerifier{}, &fakeTokenIssuer{}, nil); err == nil {
		t.Fatal("expected constructor error")
	}
}
