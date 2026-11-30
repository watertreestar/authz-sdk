package lifetime

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

func ptr[T any](value T) *T { return &value }

func TestResolverIntersectsLayers(t *testing.T) {
	resolved, err := (Resolver{}).Resolve(
		Policy{SessionAbsoluteTTL: ptr(24 * time.Hour), SessionIdleTTL: ptr(time.Hour), AccessTokenTTL: ptr(15 * time.Minute), RefreshTokenTTL: ptr(24 * time.Hour), MaxActiveSessions: ptr(5), AllowRefresh: ptr(true), SlidingExpiration: ptr(true), DisabledMethods: []string{"password"}},
		Policy{SessionAbsoluteTTL: ptr(8 * time.Hour), AccessTokenTTL: ptr(10 * time.Minute), MaxActiveSessions: ptr(2), DisabledMethods: []string{"api_key"}},
		Policy{MaxSessionTTL: ptr(4 * time.Hour), MaxAccessTokenTTL: ptr(5 * time.Minute), AllowRefresh: ptr(false)},
	)
	if err != nil {
		t.Fatal(err)
	}
	if resolved.SessionAbsoluteTTL != 4*time.Hour || resolved.AccessTokenTTL != 5*time.Minute || resolved.MaxActiveSessions != 2 {
		t.Fatalf("resolved = %#v", resolved)
	}
	if resolved.AllowRefresh || resolved.RefreshTokenTTL != 0 || !resolved.SlidingExpiration {
		t.Fatalf("boolean result = %#v", resolved)
	}
	if want := []string{"api_key", "password"}; !reflect.DeepEqual(resolved.DisabledMethods, want) {
		t.Fatalf("disabled = %v, want %v", resolved.DisabledMethods, want)
	}
}

func TestResolverDelegationRemainingCapsToken(t *testing.T) {
	resolved, err := (Resolver{}).Resolve(
		Policy{AccessTokenTTL: ptr(15 * time.Minute)},
		Policy{AccessTokenTTL: ptr(2 * time.Minute)},
	)
	if err != nil {
		t.Fatal(err)
	}
	if resolved.AccessTokenTTL != 2*time.Minute {
		t.Fatalf("ttl = %v", resolved.AccessTokenTTL)
	}
}

func TestResolverRejectsInvalidValues(t *testing.T) {
	zero := time.Duration(0)
	if _, err := (Resolver{}).Resolve(Policy{SessionIdleTTL: &zero}); err == nil {
		t.Fatal("expected invalid TTL error")
	}
	zeroSessions := 0
	if _, err := (Resolver{}).Resolve(Policy{MaxActiveSessions: &zeroSessions}); err == nil {
		t.Fatal("expected invalid session limit error")
	}
	if _, err := (Resolver{}).Resolve(Policy{TouchInterval: &zero}); !errors.Is(err, sdkerr.ErrInvalidArgument) {
		t.Fatalf("expected invalid zero touch interval error, got %v", err)
	}
	neg := -time.Second
	if _, err := (Resolver{}).Resolve(Policy{TouchInterval: &neg}); !errors.Is(err, sdkerr.ErrInvalidArgument) {
		t.Fatalf("expected invalid negative touch interval error, got %v", err)
	}
}

func TestResolverTouchIntervalStrictIntersection(t *testing.T) {
	resolved, err := (Resolver{}).Resolve(
		Policy{SessionIdleTTL: ptr(30 * time.Minute), TouchInterval: ptr(5 * time.Minute)},
		Policy{},
		Policy{TouchInterval: ptr(2 * time.Minute)},
		Policy{TouchInterval: ptr(4 * time.Minute)},
	)
	if err != nil {
		t.Fatal(err)
	}
	if resolved.TouchInterval != 2*time.Minute {
		t.Fatalf("TouchInterval = %v, want 2m", resolved.TouchInterval)
	}
}
