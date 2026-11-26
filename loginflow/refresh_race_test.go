package loginflow

import (
	"context"
	"errors"
	"testing"

	"github.com/watertreestar/authz-sdk/authn/loginstate"
)

// Login eviction is a real atomic revocation writer, not a synthetic token-only
// flag. Both orders exercise the same aggregate fences used by future T06.
func TestRefreshVersusAtomicEvictionBothOrders(t *testing.T) {
	for _, refreshFirst := range []bool{false, true} {
		name := "eviction_first"
		if refreshFirst {
			name = "refresh_first"
		}
		t.Run(name, func(t *testing.T) {
			h, m, issuer, old, now := loggedIn(t)
			h.state.Policy.Rules[0].Mode = EvictOldest
			h.state.Security.ClientPolicyVersion++
			h.addProof("replacement")
			rotate := preparedRefresh(t, refreshState(h), refreshRequest(old.RefreshToken, 2), m, issuer, now)
			eviction := prepared(t, h.load("replacement"), request(3), m, issuer, now)
			first, second := eviction, rotate
			if refreshFirst {
				first, second = rotate, eviction
			}
			if _, err := CommitAndPublishLogin(context.Background(), h, first); err != nil {
				t.Fatal(err)
			}
			if result, err := CommitAndPublishLogin(context.Background(), h, second); !errors.Is(err, loginstate.ErrCommitConflict) || result != (LoginTokens{}) {
				t.Fatal("stale writer committed", err)
			}
			if refreshFirst {
				// Reload revocation so it includes the newly tracked access token.
				retry := prepared(t, h.load("replacement"), request(4), m, issuer, now)
				if _, err := CommitAndPublishLogin(context.Background(), h, retry); err != nil {
					t.Fatal(err)
				}
			}
			for _, r := range h.state.Tokens.Tokens {
				if r.SessionID == "session-1" && !r.Revoked {
					t.Fatal("revocation missed a newly issued token")
				}
			}
			if _, err := PlanRefresh(context.Background(), refreshState(h), refreshRequest(old.RefreshToken, 5), m, now); err == nil {
				t.Fatal("revoked chain refreshed")
			}
		})
	}
}
