package loginstate

import (
	"reflect"
	"testing"
	"time"
)

func testAccessSnapshot() (Access, Snapshot, time.Time) {
	s, f := testRoots()
	now := s.CreatedAt.Add(time.Minute)
	a := Access{Profile: UserSessionProfile, Binding: s.Binding, TokenID: "jwt", IssuedAt: s.CreatedAt, NotBefore: s.CreatedAt, ExpiresAt: s.CreatedAt.Add(5 * time.Minute), Scopes: []string{"read"}, Audience: []string{"api"}, AuthenticatedAt: s.AuthenticatedAt, Methods: []string{"password"}, Assurance: 1}
	return a, Snapshot{Token: TokenRecord{Access: a.Clone(), Kind: "access_token", Version: 1}, Session: s, Family: f, Security: SecurityState{Scope: s.Binding.Scope(), AppID: s.Binding.AppID, ClientID: s.Binding.ClientID, AccountEnabled: true, ClientEnabled: true, AppEnabled: true, UserSessionAllowed: true, AuthVersion: 1, AccountVersion: 1, ClientPolicyVersion: 1}, Policy: Policy{SessionIdleTTL: 15 * time.Minute, SessionAbsoluteTTL: time.Hour}}, now
}

func TestEvaluateLifecycleRejectsEveryInvalidFact(t *testing.T) {
	a, s, now := testAccessSnapshot()
	before := s
	result, err := EvaluateLifecycle(a, s, now)
	if err != nil || result.Binding != a.Binding || result.SessionVersion != 1 {
		t.Fatal(result, err)
	}
	cases := map[string]func(*Snapshot){
		"kind":                    func(s *Snapshot) { s.Token.Kind = "refresh_token" },
		"unknown token":           func(s *Snapshot) { s.Token.Version = 0 },
		"claim mismatch":          func(s *Snapshot) { s.Token.Access.TokenID = "other" },
		"token revoked":           func(s *Snapshot) { s.Token.Revoked = true },
		"session revoked":         func(s *Snapshot) { s.Session.Revoked = true },
		"family revoked":          func(s *Snapshot) { s.Family.Revoked = true },
		"session mismatch":        func(s *Snapshot) { s.Session.Binding.SessionID = "other" },
		"family mismatch":         func(s *Snapshot) { s.Family.Binding.ClientID = "other" },
		"account scope":           func(s *Snapshot) { s.Security.Scope.SubjectID = "other" },
		"app mismatch":            func(s *Snapshot) { s.Security.AppID = "other" },
		"client mismatch":         func(s *Snapshot) { s.Security.ClientID = "other" },
		"account disabled":        func(s *Snapshot) { s.Security.AccountEnabled = false },
		"client disabled":         func(s *Snapshot) { s.Security.ClientEnabled = false },
		"app disabled":            func(s *Snapshot) { s.Security.AppEnabled = false },
		"profile disallowed":      func(s *Snapshot) { s.Security.UserSessionAllowed = false },
		"version stale":           func(s *Snapshot) { s.Security.AuthVersion++ },
		"schema":                  func(s *Snapshot) { s.Session.Binding.SchemaVersion++ },
		"negative policy":         func(s *Snapshot) { s.Policy.SessionIdleTTL = -time.Second },
		"stricter absolute":       func(s *Snapshot) { s.Policy.SessionAbsoluteTTL = time.Minute },
		"idle boundary":           func(s *Snapshot) { s.Policy.SessionIdleTTL = time.Minute },
		"future activity":         func(s *Snapshot) { s.Session.LastSeenAt = now.Add(time.Second) },
		"family outlives session": func(s *Snapshot) { s.Family.ExpiresAt = s.Session.ExpiresAt.Add(time.Second) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			candidate := s
			candidate.Token.Access = s.Token.Access.Clone()
			mutate(&candidate)
			if _, err := EvaluateLifecycle(a, candidate, now); err == nil {
				t.Fatal("invalid lifecycle accepted")
			}
		})
	}
	if !reflect.DeepEqual(s, before) {
		t.Fatal("input mutated")
	}
	for _, at := range []time.Time{time.Time{}, a.ExpiresAt, s.Session.ExpiresAt, s.Family.ExpiresAt} {
		if _, err := EvaluateLifecycle(a, s, at); err == nil {
			t.Fatal("accepted deadline/zero time")
		}
	}
	for _, mutate := range []func(*Access){func(a *Access) { a.Profile = "" }, func(a *Access) { a.Binding.FamilyID = "" }, func(a *Access) { a.Scopes = []string{"write"} }, func(a *Access) { a.Assurance = 2 }} {
		candidate := a.Clone()
		mutate(&candidate)
		if _, err := EvaluateLifecycle(candidate, s, now); err == nil {
			t.Fatal("modified claims accepted")
		}
	}
}

func TestScopeSetsDoNotExpandAndRefreshDoesNotAgeEvidence(t *testing.T) {
	a, s, now := testAccessSnapshot()
	a.Scopes = []string{"read", "list"}
	s.Token.Access = a.Clone()
	s.Token.Access.Scopes = []string{"list", "read"}
	result, err := EvaluateLifecycle(a, s, now)
	if err != nil {
		t.Fatal(err)
	}
	if !result.CheckedAt.Equal(now) || !a.AuthenticatedAt.Equal(s.Session.AuthenticatedAt) || len(a.Scopes) != 2 {
		t.Fatal("evidence or scopes changed")
	}
	s.Policy.SessionIdleTTL = 0
	if _, err := EvaluateLifecycle(a, s, a.ExpiresAt.Add(-time.Nanosecond)); err != nil {
		t.Fatal(err)
	}
}
