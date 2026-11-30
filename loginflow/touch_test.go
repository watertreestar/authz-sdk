package loginflow

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/authn/loginstate"
)

func touchFixture(t *testing.T) (*atomicLoginHost, TouchSnapshot, TouchRequest, time.Time) {
	t.Helper()
	s, m, issuer, _, start := fixture(t)
	s.Policy.Lifetime.SlidingExpiration = true
	// Long access lifetime lets tests reach idle deadlines without resigning.
	s.Policy.Lifetime.AccessTokenTTL = 30 * time.Minute
	h := newHost(s, start)
	f := prepared(t, s, request(1), m, issuer, start)
	if _, err := CommitAndPublishLogin(context.Background(), h, f); err != nil {
		t.Fatal(err)
	}
	a := f.planAccessForTest(loginstate.Access{})
	now := start.Add(10 * time.Minute)
	h.now = now
	snap := TouchSnapshot{State: h.load("proof"), Record: loginstate.TokenRecord{Access: a.Clone(), Kind: "access_token", Version: h.state.Tokens.Version}}
	r := TouchRequest{OperationID: "touch-1", RequestFingerprint: request(2).RequestFingerprint, Activity: InteractiveActivity, Access: a}
	return h, snap, r, now
}

func TestInteractiveTouchOnlyChangesActivityAndSessionVersions(t *testing.T) {
	h, s, r, now := touchFixture(t)
	before := h.load("proof")
	p, err := PlanTouch(s, r, now)
	if err != nil || p == nil {
		t.Fatal(p, err)
	}
	if !reflect.DeepEqual(before, h.load("proof")) {
		t.Fatal("planning mutated state")
	}
	if err := CommitTouch(context.Background(), h, *p); err != nil {
		t.Fatal(err)
	}
	after := h.load("proof")
	if !after.SessionRoots[0].LastSeenAt.Equal(now) || after.SessionRoots[0].Version != before.SessionRoots[0].Version+1 || after.Sessions.Version != before.Sessions.Version+1 {
		t.Fatal("activity not advanced")
	}
	if !after.SessionRoots[0].AuthenticatedAt.Equal(before.SessionRoots[0].AuthenticatedAt) || !after.SessionRoots[0].ExpiresAt.Equal(before.SessionRoots[0].ExpiresAt) || !reflect.DeepEqual(before.Refresh, after.Refresh) || !reflect.DeepEqual(before.Tokens, after.Tokens) || !reflect.DeepEqual(before.Sessions.Records[0].Evidence, after.Sessions.Records[0].Evidence) {
		t.Fatal("touch changed security evidence or fixed lifetime")
	}
	if err := CommitTouch(context.Background(), h, *p); !errors.Is(err, loginstate.ErrReauthenticationRequired) {
		t.Fatal("old success used as fresh activity", err)
	}
	clone := p.Clone()
	clone.Touch.Binding.SessionID = "other"
	if p.Touch.Binding.SessionID == "other" {
		t.Fatal("shared intent")
	}
}

func TestBackgroundAndRefreshNeverKeepSessionAlive(t *testing.T) {
	h, s, r, now := touchFixture(t)
	for _, kind := range []ActivityKind{BackgroundActivity, RefreshActivity} {
		r.Activity = kind
		p, err := PlanTouch(s, r, now)
		if err != nil || p != nil {
			t.Fatal("background created write", kind, err)
		}
	}
	if !h.state.SessionRoots[0].LastSeenAt.Equal(s.State.SessionRoots[0].LastSeenAt) {
		t.Fatal("activity changed")
	}
	r.Activity = InteractiveActivity
	s.State.Policy.Lifetime.SlidingExpiration = false
	if p, err := PlanTouch(s, r, now); err != nil || p != nil {
		t.Fatal("disabled sliding created write", err)
	}
	s.State.Policy.Lifetime.SlidingExpiration = true
	s.State.Policy.Lifetime.SessionIdleTTL = 0
	if p, err := PlanTouch(s, r, now); err != nil || p != nil {
		t.Fatal("no idle ttl created write", err)
	}
}

func TestTouchLateSubmissionAndFailuresCannotResurrect(t *testing.T) {
	for _, scenario := range []string{"idle deadline", "audit failure", "account version", "future plan", "unknown"} {
		t.Run(scenario, func(t *testing.T) {
			h, s, r, now := touchFixture(t)
			p, err := PlanTouch(s, r, now)
			if err != nil {
				t.Fatal(err)
			}
			before := h.load("proof")
			switch scenario {
			case "idle deadline":
				h.now = s.State.SessionRoots[0].LastSeenAt.Add(15 * time.Minute)
			case "audit failure":
				h.failEvents = true
			case "account version":
				h.state.Security.AccountVersion++
			case "future plan":
				h.now = now.Add(-time.Second)
			case "unknown":
				h.unknownAfterCommit = true
			}
			err = CommitTouch(context.Background(), h, *p)
			if err == nil {
				t.Fatal("failed/late touch accepted")
			}
			if scenario == "unknown" {
				if !errors.Is(err, loginstate.ErrCommitUnknown) {
					t.Fatal(err)
				}
			} else if !h.state.SessionRoots[0].LastSeenAt.Equal(before.SessionRoots[0].LastSeenAt) {
				t.Fatal("failed touch extended activity")
			}
		})
	}
}

func TestTouchAndRevokeBothOrders(t *testing.T) {
	for _, touchFirst := range []bool{false, true} {
		t.Run(map[bool]string{false: "revoke_first", true: "touch_first"}[touchFirst], func(t *testing.T) {
			h, s, r, now := touchFixture(t)
			a := authority(h, now)
			touch, err := PlanTouch(s, r, now)
			if err != nil {
				t.Fatal(err)
			}
			revoke := localPlan(t, h, a, now, 3)
			if touchFirst {
				if err := CommitTouch(context.Background(), h, *touch); err != nil {
					t.Fatal(err)
				}
				if err := CommitRevocation(context.Background(), h, revoke); !errors.Is(err, loginstate.ErrCommitConflict) {
					t.Fatal(err)
				}
				if err := CommitRevocation(context.Background(), h, localPlan(t, h, a, now, 4)); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := CommitRevocation(context.Background(), h, revoke); err != nil {
					t.Fatal(err)
				}
				if err := CommitTouch(context.Background(), h, *touch); !errors.Is(err, loginstate.ErrCommitConflict) {
					t.Fatal("stale touch resurrected session", err)
				}
			}
			assertChainRevoked(t, h)
			s.State = h.load("proof")
			if _, err := PlanTouch(s, r, now); err == nil {
				t.Fatal("revoked replanning accepted")
			}
		})
	}
}

func TestTouchBoundaryInvalidFactsAndNoBusinessReplay(t *testing.T) {
	h, s, r, now := touchFixture(t)
	for _, at := range []time.Time{time.Time{}, s.State.SessionRoots[0].CreatedAt.Add(-time.Second), s.State.SessionRoots[0].LastSeenAt.Add(15 * time.Minute)} {
		if _, err := PlanTouch(s, r, at); err == nil {
			t.Fatal("invalid time accepted", at)
		}
	}
	bad := r
	bad.Activity = "client_claimed_active"
	if _, err := PlanTouch(s, bad, now); err == nil {
		t.Fatal("unknown activity accepted")
	}
	bad = r
	bad.Access = bad.Access.Clone()
	bad.Access.Scopes = []string{"admin"}
	if _, err := PlanTouch(s, bad, now); err == nil {
		t.Fatal("altered claims accepted")
	}
	p, err := PlanTouch(s, r, now)
	if err != nil {
		t.Fatal(err)
	}
	for i := range p.Metadata.ExpectedVersions {
		c := p.Clone()
		c.Metadata.ExpectedVersions = append(c.Metadata.ExpectedVersions[:i], c.Metadata.ExpectedVersions[i+1:]...)
		if ValidateTouchPlan(c) == nil {
			t.Fatal("missing guard accepted")
		}
	}
	h.failEvents = true
	businessCalls := 0
	// Host ordering: never enter irreversible business work if admission fails.
	if err := CommitTouch(context.Background(), h, *p); err == nil {
		businessCalls++
	}
	if businessCalls != 0 {
		t.Fatal("business ran after failed touch")
	}
	h.failEvents = false
	if err := CommitTouch(context.Background(), h, *p); err != nil {
		t.Fatal(err)
	}
	businessCalls++
	// The same operation cannot be used to run business work again.
	if err := CommitTouch(context.Background(), h, *p); err == nil {
		businessCalls++
	}
	if businessCalls != 1 {
		t.Fatal("replayed business")
	}
}

func TestPlanTouchIntervalThrottlingAndValidation(t *testing.T) {
	t.Run("throttles within window while still enforcing revocation and idle expiry", func(t *testing.T) {
		h, s, r, _ := touchFixture(t)
		start := s.State.SessionRoots[0].LastSeenAt
		s.State.Policy.Lifetime.TouchInterval = 5 * time.Minute

		// Within throttle window: valid session returns (nil, nil).
		p, err := PlanTouch(s, r, start.Add(4*time.Minute+59*time.Second))
		if err != nil || p != nil {
			t.Fatalf("expected throttled nil plan, got plan=%v err=%v", p, err)
		}

		// Revoked session inside throttle window MUST return error, never (nil, nil).
		revokedSnap := s
		revokedSnap.State.Sessions = s.State.Sessions.Clone()
		revokedSnap.State.SessionRoots = append([]loginstate.SessionRoot(nil), s.State.SessionRoots...)
		revokedSnap.State.Sessions.Records[0].Status = "revoked"
		revokedSnap.State.SessionRoots[0].Revoked = true
		if _, err := PlanTouch(revokedSnap, r, start.Add(time.Minute)); !errors.Is(err, loginstate.ErrSessionInactive) {
			t.Fatalf("expected ErrSessionInactive for revoked session in throttle window, got %v", err)
		}

		// Idle-expired session MUST return error.
		if _, err := PlanTouch(s, r, start.Add(15*time.Minute)); !errors.Is(err, loginstate.ErrSessionInactive) {
			t.Fatalf("expected ErrSessionInactive when idle expired, got %v", err)
		}

		// At boundary (>= TouchInterval): produces a valid Touch plan that commits.
		atBoundary := start.Add(5 * time.Minute)
		h.now = atBoundary
		p, err = PlanTouch(s, r, atBoundary)
		if err != nil || p == nil {
			t.Fatalf("expected touch plan at boundary, got plan=%v err=%v", p, err)
		}
		if err := CommitTouch(context.Background(), h, *p); err != nil {
			t.Fatal(err)
		}
		if !h.load("proof").SessionRoots[0].LastSeenAt.Equal(atBoundary) {
			t.Fatal("LastSeenAt not updated after throttle window elapsed")
		}
	})

	t.Run("rejects negative or >= SessionIdleTTL TouchInterval", func(t *testing.T) {
		_, s, r, now := touchFixture(t)
		for _, bad := range []time.Duration{-time.Second, 15 * time.Minute, 20 * time.Minute} {
			snap := s
			snap.State.Policy.Lifetime.TouchInterval = bad
			if _, err := PlanTouch(snap, r, now); !errors.Is(err, loginstate.ErrStateInvalid) {
				t.Fatalf("TouchInterval=%v got err=%v, want ErrStateInvalid", bad, err)
			}
		}
	})
}
