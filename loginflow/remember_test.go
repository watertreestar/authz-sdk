package loginflow

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/authn/lifetime"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
)

func TestRememberMeLoginRefreshAndTouch(t *testing.T) {
	for _, remember := range []bool{false, true} {
		s, m, issuer, _, now := fixture(t)
		s.Policy.RememberMe = &lifetime.RememberMePolicy{NormalTTL: time.Hour, RememberedTTL: 6 * time.Hour}
		s.Policy.Lifetime.SlidingExpiration = true
		s.Proof.RememberMe = remember
		s.Proof.AuthenticatedAt = now.Add(-time.Minute)
		h := newHost(s, now)
		c, err := PlanLogin(context.Background(), s, request(1), m, now)
		if err != nil {
			t.Fatal(err)
		}
		a := c.Access()
		f := prepared(t, s, request(1), m, issuer, now)
		pair, err := CommitAndPublishLogin(context.Background(), h, f)
		if err != nil {
			t.Fatal(err)
		}
		root := h.state.SessionRoots[0]
		ttl := time.Hour
		if remember {
			ttl = 6 * time.Hour
		}
		if root.RememberMe != remember || !root.ExpiresAt.Equal(now.Add(ttl)) || !h.state.FamilyRoots[0].ExpiresAt.Equal(root.ExpiresAt) || !a.ExpiresAt.Equal(now.Add(5*time.Minute)) || !a.AuthenticatedAt.Equal(s.Proof.AuthenticatedAt) {
			t.Fatal("wrong selected lifetime/evidence")
		}
		// A later policy choice cannot upgrade an existing family or its root.
		h.state.Policy.RememberMe = &lifetime.RememberMePolicy{NormalTTL: 8 * time.Hour, RememberedTTL: 24 * time.Hour}
		if _, err := Refresh(context.Background(), refreshState(h), refreshRequest(pair.RefreshToken, 2), refreshDependencies(h, m, issuer, now)); err != nil {
			t.Fatal(err)
		}
		after := h.state.SessionRoots[0]
		if after.RememberMe != remember || !after.ExpiresAt.Equal(root.ExpiresAt) || !after.AuthenticatedAt.Equal(root.AuthenticatedAt) || !after.LastSeenAt.Equal(root.LastSeenAt) {
			t.Fatal("refresh expanded login")
		}
		// Use the actual committed access from the finalized plan for touch.
		access := f.planAccessForTest(loginstate.Access{})
		later := now.Add(time.Minute)
		touch, err := PlanTouch(TouchSnapshot{State: h.load("proof"), Record: loginstate.TokenRecord{Access: access, Kind: "access_token", Version: h.state.Tokens.Version}}, TouchRequest{OperationID: "touch", RequestFingerprint: request(3).RequestFingerprint, Activity: InteractiveActivity, Access: access}, later)
		if err != nil || touch == nil {
			t.Fatal(err)
		}
		updated := touch.Changes.SessionRoots[0]
		if updated.RememberMe != remember || !updated.ExpiresAt.Equal(root.ExpiresAt) || !updated.AuthenticatedAt.Equal(root.AuthenticatedAt) {
			t.Fatal("touch expanded remembered login")
		}
		bad := updated
		bad.RememberMe = !remember
		if err := root.ValidateSuccessor(bad); err == nil {
			t.Fatal("remember selection was mutable")
		}
		if _, err := PlanRefresh(context.Background(), refreshState(h), refreshRequest(pair.RefreshToken, 4), m, now.Add(15*time.Minute)); !errors.Is(err, loginstate.ErrSessionInactive) {
			t.Fatal("remember me bypassed idle timeout", err)
		}
	}
}

func TestRememberMeDisabledAndPlanValidation(t *testing.T) {
	s, m, issuer, _, now := fixture(t)
	s.Proof.RememberMe = true
	if _, err := PlanLogin(context.Background(), s, request(1), m, now); !errors.Is(err, lifetime.ErrRememberMeDisabled) {
		t.Fatal(err)
	}
	s.Policy.RememberMe = &lifetime.RememberMePolicy{NormalTTL: time.Hour}
	if _, err := PlanLogin(context.Background(), s, request(1), m, now); !errors.Is(err, lifetime.ErrRememberMeDisabled) {
		t.Fatal(err)
	}
	s.Policy.RememberMe.RememberedTTL = 8 * time.Hour
	p := prepared(t, s, request(1), m, issuer, now).Plan()
	p.Changes.SessionRoots[0].RememberMe = false
	if err := ValidateLoginPlan(p); err == nil {
		t.Fatal("proof choice mismatch accepted")
	}
}
