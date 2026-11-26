package authz

import (
	"errors"
	authn "github.com/watertreestar/authz-sdk/authn"
	"reflect"
	"testing"
	"time"
)

func TestResolveClientScopes(t *testing.T) {
	r := newOrderRegistry(t)
	client := Client{
		ID:               "settlement-worker",
		Enabled:          true,
		GrantedScopes:    []string{"order:cancel"},
		AllowedAudiences: []string{"order-service"},
	}

	got, err := r.ResolveClientScopes(client, "order-service", "order:read")
	must(t, err)
	if want := []string{"order:read"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("ResolveClientScopes() = %v, want %v", got, want)
	}

	got, err = r.ResolveClientScopes(client, "order-service", "order:cancel")
	must(t, err)
	if want := []string{"order:cancel", "order:read"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("ResolveClientScopes() = %v, want %v", got, want)
	}
}

func TestResolveClientScopesRejectsEscalation(t *testing.T) {
	r := newOrderRegistry(t)
	client := Client{
		ID:               "reader",
		Enabled:          true,
		GrantedScopes:    []string{"order:read"},
		AllowedAudiences: []string{"order-service"},
	}
	if _, err := r.ResolveClientScopes(client, "order-service", "order:cancel"); !errors.Is(err, ErrScopeNotGranted) {
		t.Fatalf("error = %v, want ErrScopeNotGranted", err)
	}
	if _, err := r.ResolveClientScopes(client, "billing-service", "order:read"); !errors.Is(err, ErrAudienceNotAllowed) {
		t.Fatalf("error = %v, want ErrAudienceNotAllowed", err)
	}
}

func TestTokenIdentityValidate(t *testing.T) {
	now := time.Now()
	identity := TokenIdentity{AuthenticatedAt: time.Unix(1700000000, 0), AuthenticationMethods: []string{"password"}, AuthenticationAssurance: 1,
		Subject:   authn.Principal{Type: authn.PrincipalService, ID: "settlement-worker"},
		Audience:  []string{"order-service"},
		ExpiresAt: now.Add(time.Minute),
	}
	if err := identity.Validate("order-service", now); err != nil {
		t.Fatal(err)
	}
	if err := identity.Validate("billing-service", now); !errors.Is(err, ErrAudienceNotAllowed) {
		t.Fatalf("error = %v, want ErrAudienceNotAllowed", err)
	}
}

func newOrderRegistry(t *testing.T) *Registry {
	t.Helper()
	r := NewRegistry()
	must(t, r.RegisterCapability(Capability{Code: "order.manage", Name: "Order management"}))
	must(t, r.RegisterPermission(Permission{Code: "order:read", Name: "Read", Capability: "order.manage"}))
	must(t, r.RegisterPermission(Permission{
		Code: "order:cancel", Name: "Cancel", Capability: "order.manage", DependsOn: []string{"order:read"},
	}))
	return r
}
