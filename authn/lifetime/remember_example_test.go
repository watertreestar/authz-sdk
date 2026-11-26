package lifetime_test

import (
	"fmt"
	"time"

	"github.com/watertreestar/authz-sdk/authn/lifetime"
)

func ExampleRememberMePolicy_Resolve() {
	ceiling := lifetime.ResolvedPolicy{SessionAbsoluteTTL: 30 * 24 * time.Hour, RefreshTokenTTL: 30 * 24 * time.Hour, AccessTokenTTL: 5 * time.Minute, SessionIdleTTL: 24 * time.Hour, AllowRefresh: true}
	policy := lifetime.RememberMePolicy{NormalTTL: 8 * time.Hour, RememberedTTL: 30 * 24 * time.Hour}
	normal, err := policy.Resolve(ceiling, false)
	if err != nil {
		panic(err)
	}
	remembered, err := policy.Resolve(ceiling, true)
	if err != nil {
		panic(err)
	}
	fmt.Println(normal.SessionAbsoluteTTL, remembered.SessionAbsoluteTTL)
	fmt.Println(normal.AccessTokenTTL, remembered.AccessTokenTTL)
	// Output:
	// 8h0m0s 720h0m0s
	// 5m0s 5m0s
}
