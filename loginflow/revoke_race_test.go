package loginflow

import (
	"context"
	"errors"
	"testing"

	"github.com/watertreestar/authz-sdk/authn/loginstate"
)

func TestSessionRevokeVersusRefreshBothCommitOrders(t *testing.T) {
	for _, refreshFirst := range []bool{false, true} {
		t.Run(map[bool]string{false: "revoke_first", true: "refresh_first"}[refreshFirst], func(t *testing.T) {
			h, m, issuer, old, now := loggedIn(t)
			a := authority(h, now)
			revoke := localPlan(t, h, a, now, 3)
			rotate := preparedRefresh(t, refreshState(h), refreshRequest(old.RefreshToken, 2), m, issuer, now)
			if refreshFirst {
				if _, err := CommitAndPublishLogin(context.Background(), h, rotate); err != nil {
					t.Fatal(err)
				}
				if err := CommitRevocation(context.Background(), h, revoke); !errors.Is(err, loginstate.ErrCommitConflict) {
					t.Fatal("stale revoke committed", err)
				}
				if err := CommitRevocation(context.Background(), h, localPlan(t, h, a, now, 4)); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := CommitRevocation(context.Background(), h, revoke); err != nil {
					t.Fatal(err)
				}
				if result, err := CommitAndPublishLogin(context.Background(), h, rotate); !errors.Is(err, loginstate.ErrCommitConflict) || result != (LoginTokens{}) {
					t.Fatal("refresh after revoke committed", err)
				}
			}
			assertChainRevoked(t, h)
		})
	}
}

func TestSubjectBarrierVersusNewLoginBothCommitOrders(t *testing.T) {
	for _, loginFirst := range []bool{false, true} {
		t.Run(map[bool]string{false: "barrier_first", true: "login_first"}[loginFirst], func(t *testing.T) {
			h, m, issuer, _, now := loggedIn(t)
			h.state.Policy.Rules[0].Limit = 3
			h.state.Security.ClientPolicyVersion++
			h.addProof("new-proof")
			a := authority(h, now)
			barrier, err := PlanRevokeSubject(h.load("proof"), RevokeSubjectRequest{RevokeRequest: revokeRequest(3)}, a, now)
			if err != nil {
				t.Fatal(err)
			}
			pending := prepared(t, h.load("new-proof"), request(2), m, issuer, now)
			if loginFirst {
				if _, err := CommitAndPublishLogin(context.Background(), h, pending); err != nil {
					t.Fatal(err)
				}
				if err := CommitRevocation(context.Background(), h, barrier); !errors.Is(err, loginstate.ErrCommitConflict) {
					t.Fatal(err)
				}
				barrier, err = PlanRevokeSubject(h.load("proof"), RevokeSubjectRequest{RevokeRequest: revokeRequest(4)}, a, now)
				if err != nil {
					t.Fatal(err)
				}
				if err := CommitRevocation(context.Background(), h, barrier); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := CommitRevocation(context.Background(), h, barrier); err != nil {
					t.Fatal(err)
				}
				if result, err := CommitAndPublishLogin(context.Background(), h, pending); !errors.Is(err, loginstate.ErrCommitConflict) || result != (LoginTokens{}) {
					t.Fatal("old-version login slipped through", err)
				}
				if _, err := PlanLogin(context.Background(), h.load("new-proof"), request(5), m, now); !errors.Is(err, loginstate.ErrVersionStale) {
					t.Fatal("old proof accepted after barrier", err)
				}
			}
			assertChainRevoked(t, h)
			if h.state.Security.AuthVersion != 2 {
				t.Fatal("missing version barrier")
			}
		})
	}
}
