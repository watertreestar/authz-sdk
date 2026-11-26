package lifetime

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestRememberMeSelectionAndCeilings(t *testing.T) {
	base := ResolvedPolicy{SessionAbsoluteTTL: 30 * 24 * time.Hour, RefreshTokenTTL: 14 * 24 * time.Hour, MaxSessionTTL: 21 * 24 * time.Hour, AccessTokenTTL: 5 * time.Minute, SessionIdleTTL: time.Hour, RequireRecentAuth: 10 * time.Minute, AllowRefresh: true, DisabledMethods: []string{"sms"}}
	policy := RememberMePolicy{NormalTTL: 8 * time.Hour, RememberedTTL: 90 * 24 * time.Hour}
	for _, remember := range []bool{false, true} {
		got, err := policy.Resolve(base, remember)
		if err != nil {
			t.Fatal(err)
		}
		want := base
		want.SessionAbsoluteTTL, want.RefreshTokenTTL = 8*time.Hour, 8*time.Hour
		if remember {
			want.SessionAbsoluteTTL, want.RefreshTokenTTL = 21*24*time.Hour, 14*24*time.Hour
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("selection %v: %+v", remember, got)
		}
		got.DisabledMethods[0] = "changed"
		if base.DisabledMethods[0] != "sms" {
			t.Fatal("mutated base")
		}
	}
	if _, err := (RememberMePolicy{NormalTTL: time.Hour}).Resolve(base, true); !errors.Is(err, ErrRememberMeDisabled) {
		t.Fatal(err)
	}
	for _, bad := range []RememberMePolicy{{}, {NormalTTL: -1}, {NormalTTL: time.Hour, RememberedTTL: time.Minute}, {NormalTTL: time.Hour, RememberedTTL: -1}} {
		if _, err := bad.Resolve(base, false); err == nil {
			t.Fatal("invalid profile accepted", bad)
		}
	}
}
