package loginflow

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/authn/loginstate"
)

func TestRevokeOthersAtomicAndAppScoped(t *testing.T) {
	h, m, issuer, current, now := loggedIn(t)
	h.state.Policy.Rules[0].Limit = 10
	h.state.Security.ClientPolicyVersion++
	h.addProof("second")
	other, err := Login(context.Background(), h.load("second"), request(2), refreshDependencies(h, m, issuer, now))
	if err != nil {
		t.Fatal(err)
	}
	// Add another app to the same complete namespace.
	h.state.Security.AppID = "reports"
	h.addProof("reports")
	proof := h.proofs["reports"]
	proof.AppID = "reports"
	h.proofs[proof.ID] = proof
	if _, err := Login(context.Background(), h.load("reports"), request(3), refreshDependencies(h, m, issuer, now)); err != nil {
		t.Fatal(err)
	}
	h.state.Security.AppID = "bank"
	a := authority(h, now)
	p, err := PlanRevokeOthers(h.load("proof"), RevokeOthersRequest{RevokeRequest: revokeRequest(4), AppID: "bank", KeepSessionID: "session-1"}, a, now)
	if err != nil {
		t.Fatal(err)
	}
	before := h.load("proof")
	h.failEvents = true
	if err := CommitRevocation(context.Background(), h, p); err == nil {
		t.Fatal("ignored atomic failure")
	}
	if !reflect.DeepEqual(before, h.load("proof")) {
		t.Fatal("partially revoked")
	}
	h.failEvents = false
	if err := CommitRevocation(context.Background(), h, p); err != nil {
		t.Fatal(err)
	}
	for _, r := range h.state.SessionRoots {
		if r.Revoked != (r.Binding.SessionID == "session-2") {
			t.Fatal("wrong session selected", r.Binding.SessionID)
		}
	}
	for _, f := range h.state.FamilyRoots {
		if f.Revoked != (f.Binding.SessionID == "session-2") {
			t.Fatal("wrong family selected")
		}
	}
	for _, token := range h.state.Tokens.Tokens {
		if token.Revoked != (token.SessionID == "session-2") {
			t.Fatal("wrong token selected")
		}
	}
	if len(h.outbox) != 1 || h.outbox[0].SessionID != "session-2" {
		t.Fatal("wrong notification")
	}
	if _, err := PlanRefresh(context.Background(), refreshState(h), refreshRequest(other.RefreshToken, 5), m, now); err == nil {
		t.Fatal("other device still refreshes")
	}
	if _, err := PlanRefresh(context.Background(), refreshState(h), refreshRequest(current.RefreshToken, 6), m, now); err != nil {
		t.Fatal("current device revoked", err)
	}
	if err := CommitRevocation(context.Background(), h, p); err != nil {
		t.Fatal("replay", err)
	}
}

func TestRevokeOthersFencesConcurrentLoginAndRetainedExpiry(t *testing.T) {
	for _, loginFirst := range []bool{false, true} {
		h, m, issuer, _, now := loggedIn(t)
		h.state.Policy.Rules[0].Limit = 10
		h.state.Security.ClientPolicyVersion++
		h.addProof("second")
		a := authority(h, now)
		p, err := PlanRevokeOthers(h.load("proof"), RevokeOthersRequest{RevokeRequest: revokeRequest(3), AppID: "bank", KeepSessionID: "session-1"}, a, now)
		if err != nil {
			t.Fatal(err)
		}
		f := prepared(t, h.load("second"), request(2), m, issuer, now)
		if loginFirst {
			if _, err := CommitAndPublishLogin(context.Background(), h, f); err != nil {
				t.Fatal(err)
			}
			if err := CommitRevocation(context.Background(), h, p); !errors.Is(err, loginstate.ErrCommitConflict) {
				t.Fatal("stale revocation committed", err)
			}
		} else {
			// A no-op logout-others does not need to block a login ordered after it.
			if err := CommitRevocation(context.Background(), h, p); err != nil {
				t.Fatal(err)
			}
			if _, err := CommitAndPublishLogin(context.Background(), h, f); err != nil {
				t.Fatal(err)
			}
		}
	}
	h, _, _, _, now := loggedIn(t)
	a := authority(h, now)
	r := RevokeOthersRequest{RevokeRequest: revokeRequest(2), AppID: "bank", KeepSessionID: "session-1"}
	p, err := PlanRevokeOthers(h.load("proof"), r, a, now)
	if err != nil {
		t.Fatal(err)
	}
	h.now = now.Add(15 * time.Minute)
	if err := CommitRevocation(context.Background(), h, p); err == nil {
		t.Fatal("retained session expired at commit")
	}
	for _, id := range []string{"", "missing"} {
		r.KeepSessionID = id
		if _, err := PlanRevokeOthers(h.load("proof"), r, a, now); err == nil {
			t.Fatal("invalid retained session accepted")
		}
	}
	for _, mutate := range []func(*Plan){
		func(p *Plan) { p.Changes.SessionRoots[0].Revoked = true },
		func(p *Plan) { p.Changes.FamilyRoots[0].Revoked = true },
		func(p *Plan) { p.Changes.FamilyRoots = nil },
		func(p *Plan) { p.Revocation.KeepSessionID = "other" },
		func(p *Plan) { p.Metadata.ReadGuards = nil },
	} {
		bad := p.Clone()
		mutate(&bad)
		if err := ValidateRevokePlan(bad); err == nil {
			t.Fatal("invalid keep intent accepted")
		}
	}
}

func TestRevokeAllOthersRetainsCurrentAcrossApps(t *testing.T) {
	h, m, issuer, current, now := loggedIn(t)
	h.state.Policy.Rules[0].Limit = 10
	h.state.Security.ClientPolicyVersion++
	h.addProof("second")
	otherSameApp, err := Login(context.Background(), h.load("second"), request(2), refreshDependencies(h, m, issuer, now))
	if err != nil {
		t.Fatal(err)
	}
	h.state.Security.AppID = "reports"
	h.addProof("reports")
	proof := h.proofs["reports"]
	proof.AppID = "reports"
	h.proofs[proof.ID] = proof
	otherApp, err := Login(context.Background(), h.load("reports"), request(3), refreshDependencies(h, m, issuer, now))
	if err != nil {
		t.Fatal(err)
	}
	h.state.Security.AppID = "bank"

	a := authority(h, now)
	p, err := PlanRevokeAllOthers(h.load("proof"), RevokeAllOthersRequest{RevokeRequest: revokeRequest(4), AppID: "bank", KeepSessionID: "session-1"}, a, now)
	if err != nil {
		t.Fatal(err)
	}
	if p.Metadata.Kind != loginstate.RevokeAllOthers || len(p.Metadata.ReadGuards) != 1 || p.Changes.AccountSecurity != nil {
		t.Fatalf("unexpected revoke_all_others plan: %+v", p.Metadata)
	}
	if len(p.OutboxEvents) != 2 || p.OutboxEvents[0].SessionID != "session-2" || p.OutboxEvents[1].SessionID != "session-3" {
		t.Fatalf("unexpected outbox=%+v", p.OutboxEvents)
	}
	if err := CommitRevocation(context.Background(), h, p); err != nil {
		t.Fatal(err)
	}
	if h.state.Security.AuthVersion != 1 || !h.state.Security.AccountEnabled {
		t.Fatalf("RevokeAllOthers should not advance AuthVersion or freeze: %+v", h.state.Security)
	}
	for _, r := range h.state.SessionRoots {
		if r.Revoked != (r.Binding.SessionID != "session-1") {
			t.Fatalf("wrong session revoked state: %s revoked=%v", r.Binding.SessionID, r.Revoked)
		}
	}
	if _, err := PlanRefresh(context.Background(), refreshState(h), refreshRequest(otherSameApp.RefreshToken, 5), m, now); err == nil {
		t.Fatal("same-app other session still refreshes")
	}
	h.state.Security.AppID = "reports"
	if _, err := PlanRefresh(context.Background(), refreshState(h), refreshRequest(otherApp.RefreshToken, 6), m, now); err == nil {
		t.Fatal("other-app session still refreshes")
	}
	h.state.Security.AppID = "bank"
	if _, err := PlanRefresh(context.Background(), refreshState(h), refreshRequest(current.RefreshToken, 7), m, now); err != nil {
		t.Fatalf("retained session revoked: %v", err)
	}

	// Retained session expiry at commit time fails closed.
	h2, _, _, _, now2 := loggedIn(t)
	a2 := authority(h2, now2)
	p2, err := PlanRevokeAllOthers(h2.load("proof"), RevokeAllOthersRequest{RevokeRequest: revokeRequest(2), AppID: "bank", KeepSessionID: "session-1"}, a2, now2)
	if err != nil {
		t.Fatal(err)
	}
	h2.now = now2.Add(15 * time.Minute)
	if err := CommitRevocation(context.Background(), h2, p2); err == nil {
		t.Fatal("expired retained session committed")
	}
}
