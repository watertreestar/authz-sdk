package loginflow

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/credential/refresh"
	"github.com/watertreestar/authz-sdk/logout"
)

func authority(h *atomicLoginHost, now time.Time) RevocationAuthority {
	a := RevocationAuthority{ID: "self-authority", Version: 1, Actor: h.state.Scope, Target: h.state.Scope, Self: true, ExpiresAt: now.Add(time.Hour)}
	h.authorities[a.ID] = a
	return a
}
func revokeRequest(n int) RevokeRequest {
	r := request(n)
	return RevokeRequest{OperationID: r.OperationID, RequestFingerprint: r.RequestFingerprint, Reason: "user_logout"}
}
func localPlan(t *testing.T, h *atomicLoginHost, a RevocationAuthority, now time.Time, n int) Plan {
	t.Helper()
	p, err := PlanRevokeSession(h.load("proof"), RevokeSessionRequest{RevokeRequest: revokeRequest(n), AppID: "bank", SessionID: "session-1"}, a, now)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func assertChainRevoked(t *testing.T, h *atomicLoginHost) {
	t.Helper()
	for _, r := range h.state.SessionRoots {
		if !r.Revoked {
			t.Fatal("session still active")
		}
	}
	for _, f := range h.state.Refresh.Families {
		if f.Status != refresh.FamilyRevoked {
			t.Fatal("real family not revoked")
		}
	}
	for _, r := range h.state.Tokens.Tokens {
		if !r.Revoked {
			t.Fatal("token not revoked")
		}
	}
}

func TestSessionRevocationAtomicIdempotentAndOfflineNotification(t *testing.T) {
	h, m, _, old, now := loggedIn(t)
	a := authority(h, now)
	p := localPlan(t, h, a, now, 2)
	if err := CommitRevocation(context.Background(), h, p); err != nil {
		t.Fatal(err)
	}
	assertChainRevoked(t, h)
	if len(h.outbox) != 1 {
		t.Fatal("notification not planned")
	}
	// Outbox is deliberately never delivered. The chain is already invalid.
	if _, err := PlanRefresh(context.Background(), refreshState(h), refreshRequest(old.RefreshToken, 3), m, now); err == nil {
		t.Fatal("notification failure restored login")
	}
	count := len(h.events)
	state := h.load("proof")
	if err := CommitRevocation(context.Background(), h, p); err != nil {
		t.Fatal("idempotent replay failed", err)
	}
	again := localPlan(t, h, a, now, 4)
	if len(again.AuditEvents) != 0 || len(again.OutboxEvents) != 0 {
		t.Fatal("duplicate business events")
	}
	if err := CommitRevocation(context.Background(), h, again); err != nil {
		t.Fatal(err)
	}
	if count != len(h.events) || !reflect.DeepEqual(state, h.load("proof")) {
		t.Fatal("idempotent revoke changed state")
	}
}

func TestRevocationAuthorizationScopeAndExpiry(t *testing.T) {
	h, _, _, _, now := loggedIn(t)
	a := authority(h, now)
	for name, change := range map[string]func(*RevocationAuthority){
		"foreign tenant":     func(a *RevocationAuthority) { a.Actor.TenantID = "other" },
		"foreign issuer":     func(a *RevocationAuthority) { a.Actor.Issuer = "other" },
		"other subject self": func(a *RevocationAuthority) { a.Actor.SubjectID = "admin" },
		"no rights":          func(a *RevocationAuthority) { a.Self = false },
		"foreign target":     func(a *RevocationAuthority) { a.Target.SubjectID = "other" },
		"expired":            func(a *RevocationAuthority) { a.ExpiresAt = now },
	} {
		t.Run(name, func(t *testing.T) {
			bad := a
			change(&bad)
			if _, err := PlanRevokeSession(h.load("proof"), RevokeSessionRequest{RevokeRequest: revokeRequest(2), AppID: "bank", SessionID: "session-1"}, bad, now); err == nil {
				t.Fatal("unauthorized revoke")
			}
		})
	}
	for _, r := range []RevokeSessionRequest{{RevokeRequest: revokeRequest(2), AppID: "bank"}, {RevokeRequest: revokeRequest(2), AppID: "other", SessionID: "session-1"}, {RevokeRequest: revokeRequest(2), AppID: "bank", SessionID: "foreign"}} {
		if _, err := PlanRevokeSession(h.load("proof"), r, a, now); err == nil {
			t.Fatal("unknown/wrong scope accepted")
		}
	}
	p := localPlan(t, h, a, now, 2)
	h.now = a.ExpiresAt
	if err := CommitRevocation(context.Background(), h, p); err == nil || h.state.SessionRoots[0].Revoked {
		t.Fatal("expired authority committed")
	}
	// An explicitly authorized same-tenant manager can target another subject.
	a.Actor.SubjectID = "admin"
	a.Manage = true
	a.ExpiresAt = now.Add(time.Hour)
	h.authorities[a.ID] = a
	h.now = now
	if err := CommitRevocation(context.Background(), h, localPlan(t, h, a, now, 3)); err != nil {
		t.Fatal(err)
	}
}

func TestRevokeFailureAndAuthorityVersionConflict(t *testing.T) {
	for _, scenario := range []string{"audit", "authority_changed", "unknown"} {
		t.Run(scenario, func(t *testing.T) {
			h, _, _, _, now := loggedIn(t)
			a := authority(h, now)
			p := localPlan(t, h, a, now, 2)
			before := h.load("proof")
			switch scenario {
			case "audit":
				h.failEvents = true
			case "authority_changed":
				a.Version++
				h.authorities[a.ID] = a
			case "unknown":
				h.unknownAfterCommit = true
			}
			err := CommitRevocation(context.Background(), h, p)
			if err == nil {
				t.Fatal("expected failure")
			}
			if scenario == "unknown" {
				if !errors.Is(err, loginstate.ErrCommitUnknown) {
					t.Fatal(err)
				}
				assertChainRevoked(t, h)
			} else if !reflect.DeepEqual(before, h.load("proof")) {
				t.Fatal("partial revocation")
			}
		})
	}
}

func TestRevokeExpiredDisabledSessionStillSucceeds(t *testing.T) {
	h, _, _, _, now := loggedIn(t)
	a := authority(h, now)
	h.state.Security.AccountEnabled = false
	h.state.Security.AccountVersion++
	later := now.Add(24 * time.Hour)
	a.ExpiresAt = later.Add(time.Hour)
	h.authorities[a.ID] = a
	h.now = later
	p := localPlan(t, h, a, later, 2)
	if err := CommitRevocation(context.Background(), h, p); err != nil {
		t.Fatal("revocation incorrectly requires live login", err)
	}
	assertChainRevoked(t, h)
}

func TestPlatformGroupDoesNotRevokeOtherPlatforms(t *testing.T) {
	h, m, issuer, _, now := loggedIn(t)
	h.state.Policy.Rules[0].Limit = 3
	h.state.Security.ClientPolicyVersion++
	h.addProof("web-proof")
	proof := h.proofs["web-proof"]
	proof.PlatformClass = "web"
	h.proofs[proof.ID] = proof
	if _, err := Login(context.Background(), h.load(proof.ID), request(2), refreshDependencies(h, m, issuer, now)); err != nil {
		t.Fatal(err)
	}
	a := authority(h, now)
	p, err := PlanRevokeGroup(h.load("proof"), RevokeGroupRequest{RevokeRequest: revokeRequest(3), AppID: "bank", PlatformClass: "ios"}, a, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := CommitRevocation(context.Background(), h, p); err != nil {
		t.Fatal(err)
	}
	for _, r := range h.state.SessionRoots {
		if r.Revoked != (r.PlatformClass == "ios") {
			t.Fatal("group scope expanded")
		}
	}
}

func TestSubjectBarrierAndFreeze(t *testing.T) {
	h, _, _, _, now := loggedIn(t)
	a := authority(h, now)
	p, err := PlanRevokeSubject(h.load("proof"), RevokeSubjectRequest{RevokeRequest: revokeRequest(2), Freeze: true}, a, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := CommitRevocation(context.Background(), h, p); err != nil {
		t.Fatal(err)
	}
	if h.state.Security.AuthVersion != 2 || h.state.Security.AccountVersion != 2 || h.state.Security.AccountEnabled {
		t.Fatal("barrier not advanced/frozen")
	}
	assertChainRevoked(t, h)
	count := len(h.events)
	if err := CommitRevocation(context.Background(), h, p); err != nil || h.state.Security.AuthVersion != 2 || len(h.events) != count {
		t.Fatal("duplicate barrier applied")
	}
	if p.Changes.AccountSecurity == nil {
		t.Fatal("missing security write")
	}
	clone := p.Clone()
	clone.Changes.AccountSecurity.AuthVersion = 100
	clone.Revocation.Reason = "other"
	if p.Changes.AccountSecurity.AuthVersion != 2 || p.Revocation.Reason == "other" {
		t.Fatal("shared mutation")
	}
}

func TestOIDCLocalLogoutAdapterRevokesRealFamily(t *testing.T) {
	h, _, _, _, now := loggedIn(t)
	a := authority(h, now)
	result, err := logout.NewPlanner(logout.WithClock(func() time.Time { return now })).Plan(logout.Request{Scope: logout.ScopeLocal, TenantID: "tenant", AccountID: "alice", AppID: "bank", SessionID: "session-1"}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	adapter := LocalLogoutAdapter{Snapshot: h.load("proof"), Authority: a, Request: revokeRequest(2), Clock: func() time.Time { return now }, Committer: h}
	bad := result
	bad.Effects = append([]logout.Effect(nil), result.Effects...)
	bad.Effects[1].SessionID = ""
	if adapter.CommitLogout(context.Background(), bad) == nil {
		t.Fatal("broad token effect accepted")
	}
	if err := adapter.CommitLogout(context.Background(), result); err != nil {
		t.Fatal(err)
	}
	assertChainRevoked(t, h)
	if strings.Contains(adapter.Request.RequestFingerprint, "secret") {
		t.Fatal("unexpected secret")
	}
}
