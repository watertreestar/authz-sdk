package loginflow

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/authn/loginstate"
)

func TestAdmissionDeterministicOverlappingGroupsAndRejectPrecedence(t *testing.T) {
	s, _, _, _, now := fixture(t)
	makeRoot := func(id, platform string) loginstate.SessionRoot {
		return loginstate.SessionRoot{Binding: loginstate.Binding{SchemaVersion: 1, Issuer: s.Scope.Issuer, TenantID: s.Scope.TenantID, SubjectType: "user", SubjectID: s.Scope.SubjectID, AppID: "bank", ClientID: platform, SessionID: id, FamilyID: "family-" + id, AuthVersion: 1}, Version: 1, PlatformClass: platform, CreatedAt: now, LastSeenAt: now, AuthenticatedAt: now, ExpiresAt: now.Add(time.Hour), AbsoluteExpiresAt: now.Add(time.Hour)}
	}
	roots := []loginstate.SessionRoot{makeRoot("b", "android"), makeRoot("a", "ios"), makeRoot("web", "web")}
	rules := []AdmissionRule{{ID: "all", Limit: 3, Mode: EvictOldest}, {ID: "mobile", Platforms: []string{"ios", "android"}, Limit: 1, Mode: EvictOldest}, {ID: "ios", Platforms: []string{"ios"}, Limit: 1, Mode: EvictOldest}}
	before := append([]loginstate.SessionRoot(nil), roots...)
	victims, err := PlanAdmission(roots, s.Scope, "bank", "ios", rules, now, 0)
	if err != nil || !reflect.DeepEqual(victims, []string{"a", "b"}) {
		t.Fatal(victims, err)
	}
	rules[0], rules[2] = rules[2], rules[0]
	roots[0], roots[2] = roots[2], roots[0]
	reordered, err := PlanAdmission(roots, s.Scope, "bank", "ios", rules, now, 0)
	if err != nil || !reflect.DeepEqual(reordered, victims) {
		t.Fatal("nondeterministic", reordered, err)
	}
	if before[0].Revoked || before[1].Revoked {
		t.Fatal("mutated roots")
	}
	rules = append(rules, AdmissionRule{ID: "reject", Limit: 3, Mode: RejectNew})
	if result, err := PlanAdmission(roots, s.Scope, "bank", "ios", rules, now, 0); !errors.Is(err, loginstate.ErrAdmissionDenied) || len(result) != 0 {
		t.Fatal("eviction bypassed RejectNew")
	}
	for _, bad := range []AdmissionRule{{ID: "x", Limit: 0, Mode: EvictOldest}, {ID: "x", Limit: 1, Mode: "bad"}, {ID: "x", Limit: 1, Mode: EvictOldest, Platforms: []string{"ios", "ios"}}} {
		if _, err := PlanAdmission(roots, s.Scope, "bank", "ios", []AdmissionRule{bad}, now, 0); err == nil {
			t.Fatal("bad policy")
		}
	}
	expired := makeRoot("expired", "ios")
	expired.LastSeenAt = now.Add(-time.Hour)
	expired.CreatedAt = expired.LastSeenAt
	expired.AuthenticatedAt = expired.CreatedAt
	if result, err := PlanAdmission([]loginstate.SessionRoot{expired}, s.Scope, "bank", "ios", []AdmissionRule{{ID: "all", Limit: 1, Mode: RejectNew}}, now, 15*time.Minute); err != nil || len(result) != 0 {
		t.Fatal("idle session counted", err)
	}
}

func TestEvictionAndNewLoginCommitTogether(t *testing.T) {
	s, m, issuer, _, now := fixture(t)
	s.Policy.Rules = []AdmissionRule{{ID: "all", Limit: 1, Mode: EvictOldest}, {ID: "mobile", Limit: 1, Mode: EvictOldest}}
	host := newHost(s, now)
	first, err := Login(context.Background(), host.load("proof"), request(1), LoginDependencies{Issuer: issuer, Refresh: m, Committer: host, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	host.addProof("proof-2")
	second := prepared(t, host.load("proof-2"), request(2), m, issuer, now)
	plan := second.Plan()
	revokedSessions, revokedFamilies, revokedTokens := 0, 0, 0
	for _, r := range plan.Changes.SessionRoots {
		if r.Revoked {
			revokedSessions++
		}
	}
	for _, r := range plan.Changes.FamilyRoots {
		if r.Revoked {
			revokedFamilies++
		}
	}
	for _, r := range plan.Changes.Tokens.Tokens {
		if r.Revoked {
			revokedTokens++
		}
	}
	if revokedSessions != 1 || revokedFamilies != 1 || revokedTokens != 2 || len(plan.OutboxEvents) != 1 {
		t.Fatal("incomplete eviction plan")
	}
	// Failure after planning leaves BOTH old chain and new proof unchanged.
	host.failEvents = true
	result, err := CommitAndPublishLogin(context.Background(), host, second)
	if err == nil || result != (LoginTokens{}) || host.state.SessionRoots[0].Revoked || host.proofs["proof-2"].Consumed {
		t.Fatal("partial eviction")
	}
	host.failEvents = false
	retry := prepared(t, host.load("proof-2"), request(3), m, issuer, now)
	result, err = CommitAndPublishLogin(context.Background(), host, retry)
	if err != nil {
		t.Fatal(err)
	}
	if result.AccessToken == first.AccessToken || !host.state.SessionRoots[0].Revoked || host.state.SessionRoots[1].Revoked || !host.proofs["proof-2"].Consumed {
		t.Fatal("wrong committed eviction")
	}
	for _, g := range host.state.Groups {
		if g.Version != 2 {
			t.Fatal("group not guarded/advanced", g)
		}
	}
}

func TestLoginInputValidationAndNoMutation(t *testing.T) {
	s, m, _, _, now := fixture(t)
	for name, mutate := range map[string]func(*LoginSnapshot){
		"proof tenant":     func(s *LoginSnapshot) { s.Proof.Scope.TenantID = "foreign" },
		"proof consumed":   func(s *LoginSnapshot) { s.Proof.Consumed = true },
		"proof stale":      func(s *LoginSnapshot) { s.Proof.AuthVersion++ },
		"proof expired":    func(s *LoginSnapshot) { s.Proof.ExpiresAt = now },
		"future proof":     func(s *LoginSnapshot) { s.Proof.AuthenticatedAt = now.Add(time.Second) },
		"no refresh":       func(s *LoginSnapshot) { s.Policy.Lifetime.AllowRefresh = false },
		"no rules":         func(s *LoginSnapshot) { s.Policy.Rules = nil },
		"disabled":         func(s *LoginSnapshot) { s.Security.AppEnabled = false },
		"incomplete roots": func(s *LoginSnapshot) { s.SessionRoots = []loginstate.SessionRoot{{}} },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := s
			mutate(&candidate)
			if _, err := PlanLogin(context.Background(), candidate, request(1), m, now); err == nil {
				t.Fatal("invalid login accepted")
			}
		})
	}
	if _, err := PlanLogin(context.Background(), s, request(1), m, now.Add(time.Nanosecond)); err == nil {
		t.Fatal("fractional JWT time accepted")
	}
}
