package restriction

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	authorization "github.com/watertreestar/authz-sdk/authz"
	"github.com/watertreestar/authz-sdk/resource"
)

type baseFunc func(context.Context, authn.SecurityContext, string, resource.Resource) (authorization.Decision, error)

func (f baseFunc) AuthorizeSecurity(ctx context.Context, s authn.SecurityContext, p string, r resource.Resource) (authorization.Decision, error) {
	return f(ctx, s, p, r)
}

func TestRestrictionAuthorizerPreservesConstraintsAndChecksActor(t *testing.T) {
	s, admin, now := fixture(t)
	tr, err := Disable(s, DisableRequest{AppID: "forum", Service: "comment", Level: 2, Reason: "abuse", Actor: admin}, now)
	if err != nil {
		t.Fatal(err)
	}
	base := authorization.Decision{Effect: authorization.EffectModify, Constraints: []authorization.Constraint{{Kind: "row_filter", Attributes: map[string]any{"owner": "1001"}}}, Reason: "owned data", Source: "base", AuditEvents: []audit.Event{{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryAuthorization, Action: "authorize", Outcome: audit.OutcomeSuccess, At: now}}}
	before := base
	permissions := map[string]Requirement{"comment.write": {Service: "comment", Level: 1}}
	providerCalls := 0
	a, err := NewAuthorizer(Config{Base: baseFunc(func(context.Context, authn.SecurityContext, string, resource.Resource) (authorization.Decision, error) {
		return base, nil
	}), Provider: ProviderFunc(func(_ context.Context, subject Subject) (State, error) {
		providerCalls++
		if subject == s.Subject {
			return tr.State, nil
		}
		return State{Subject: subject}, nil
	}), Permissions: permissions, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	// Startup mapping is detached from caller mutations.
	permissions["comment.write"] = Requirement{Service: "ignored", Level: 100}
	security := authn.SecurityContext{Principal: authn.Principal{Type: s.Subject.Type, TenantID: s.Subject.TenantID, ID: s.Subject.ID}}
	target := resource.Resource{TenantID: "tenant", AppID: "forum", Kind: "post", ID: "42"}
	for _, permission := range []string{" comment.write", "comment.write ", "comment.write\n"} {
		if d, err := a.AuthorizeSecurity(context.Background(), security, permission, target); err == nil || d.Allowed() {
			t.Fatal("noncanonical permission bypassed restriction mapping", permission, d, err)
		}
	}
	d, err := a.AuthorizeSecurity(context.Background(), security, "comment.write", target)
	if !errors.Is(err, ErrDenied) || d.Allowed() || len(d.AuditEvents) != 2 || !d.AuditEvents[1].Valid() {
		t.Fatal(d, err)
	}
	if !reflect.DeepEqual(base, before) {
		t.Fatal("mutated base")
	}
	// Same local account ID in the admin namespace has no ban.
	adminSecurity := authn.SecurityContext{Principal: authn.Principal{Type: admin.Type, TenantID: admin.TenantID, ID: admin.ID}}
	d, err = a.AuthorizeSecurity(context.Background(), adminSecurity, "comment.write", target)
	if err != nil || !reflect.DeepEqual(d, base) {
		t.Fatal("lost modify decision or crossed account systems", d, err)
	}
	// Delegating the restricted user to a different subject cannot evade the ban.
	adminSecurity.Principal.Actor = &security.Principal
	d, err = a.AuthorizeSecurity(context.Background(), adminSecurity, "comment.write", target)
	if !errors.Is(err, ErrDenied) || d.Allowed() {
		t.Fatal("actor bypass", d, err)
	}
	providerCalls = 0
	d, err = a.AuthorizeSecurity(context.Background(), security, "post.read", target)
	if err != nil || !reflect.DeepEqual(d, base) || providerCalls != 0 {
		t.Fatal("unrelated business affected", d, err)
	}
	base = authorization.Deny("no role", "base")
	d, err = a.AuthorizeSecurity(context.Background(), security, "comment.write", target)
	if err != nil || d.Allowed() || providerCalls != 0 {
		t.Fatal("upgraded base denial", d, err)
	}
}

func TestRestrictionAuthorizerFailClosed(t *testing.T) {
	s, _, now := fixture(t)
	security := authn.SecurityContext{Principal: authn.Principal{Type: s.Subject.Type, TenantID: s.Subject.TenantID, ID: s.Subject.ID}}
	target := resource.Resource{TenantID: "tenant", AppID: "forum", Kind: "post", ID: "42"}
	for _, tc := range []struct {
		name     string
		provider Provider
		want     error
	}{
		{"outage", ProviderFunc(func(context.Context, Subject) (State, error) { return State{}, errors.New("storage down") }), ErrUnavailable},
		{"zero state", ProviderFunc(func(context.Context, Subject) (State, error) { return State{}, nil }), ErrInvalid},
		{"foreign", ProviderFunc(func(context.Context, Subject) (State, error) {
			bad := s
			bad.Subject.TenantID = "other"
			return bad, nil
		}), ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, err := NewAuthorizer(Config{Base: baseFunc(func(context.Context, authn.SecurityContext, string, resource.Resource) (authorization.Decision, error) {
				return authorization.Allow("base", "base"), nil
			}), Provider: tc.provider, Permissions: map[string]Requirement{"write": {Service: "comment", Level: 1}}, Clock: func() time.Time { return now }})
			if err != nil {
				t.Fatal(err)
			}
			d, err := a.AuthorizeSecurity(context.Background(), security, "write", target)
			if !errors.Is(err, tc.want) || d.Allowed() {
				t.Fatal(d, err)
			}
		})
	}
	called := false
	a, err := NewAuthorizer(Config{Base: baseFunc(func(context.Context, authn.SecurityContext, string, resource.Resource) (authorization.Decision, error) {
		called = true
		return authorization.Allow("base", "base"), nil
	}), Provider: ProviderFunc(func(context.Context, Subject) (State, error) { return s, nil }), Permissions: map[string]Requirement{"write": {Service: "comment", Level: 1}}, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	cycle := security
	cycle.Principal.Actor = &cycle.Principal
	if d, err := a.AuthorizeSecurity(context.Background(), cycle, "write", target); err == nil || d.Allowed() || called {
		t.Fatal("actor cycle reached downstream")
	}
	target.TenantID = "foreign"
	if d, err := a.AuthorizeSecurity(context.Background(), security, "write", target); err == nil || d.Allowed() {
		t.Fatal("foreign target accepted")
	}
}
