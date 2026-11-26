package restriction

import (
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/accountsystem"
	"github.com/watertreestar/authz-sdk/authn"
)

func fixture(t *testing.T) (State, Subject, time.Time) {
	t.Helper()
	id, err := accountsystem.SubjectID("user", "1001")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := accountsystem.SubjectID("admin", "1001")
	if err != nil {
		t.Fatal(err)
	}
	return State{Subject: Subject{Type: authn.PrincipalUser, TenantID: "tenant", ID: id}}, Subject{Type: authn.PrincipalUser, TenantID: "tenant", ID: admin}, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
}

func TestBusinessLevelsScopeAndExpiry(t *testing.T) {
	s, actor, now := fixture(t)
	tr, err := Disable(s, DisableRequest{AppID: "forum", Service: "comment", Level: 2, Duration: time.Hour, Reason: "abuse", Actor: actor}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Rules) != 0 || s.Version != 0 || tr.ExpectedVersion != 0 || tr.State.Version != 1 || len(tr.AuditEvents) != 1 || !tr.AuditEvents[0].Valid() {
		t.Fatal("invalid transition")
	}
	for _, tc := range []struct {
		app, service string
		level        int
		at           time.Time
		blocked      bool
	}{
		{"forum", "comment", 1, now, true},
		{"forum", "comment", 2, now, true},
		{"forum", "comment", 3, now, false},
		{"forum", "read", 1, now, false},
		{"bank", "comment", 1, now, false},
		{"forum", "comment", 1, now.Add(time.Hour - time.Nanosecond), true},
		{"forum", "comment", 1, now.Add(time.Hour), false},
	} {
		got, err := Check(tr.State, tc.app, tc.service, tc.level, tc.at)
		if err != nil || got.Restricted != tc.blocked || got.Version != 1 {
			t.Fatal(tc, got, err)
		}
	}
	result, _ := Check(tr.State, "forum", "comment", 1, now)
	result.Rule.Level = 99
	if tr.State.Rules[0].Level != 2 {
		t.Fatal("check leaked mutable state")
	}
	global, err := Disable(tr.State, DisableRequest{Service: "comment", Level: 5, Reason: "repeat abuse", Actor: actor}, now)
	if err != nil {
		t.Fatal(err)
	}
	removed, err := Remove(global.State, RemoveRequest{AppID: "forum", Service: "comment", Reason: "appeal", Actor: actor}, now)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := Check(removed.State, "forum", "comment", 5, now.Add(365*24*time.Hour)); err != nil || !result.Restricted || result.Rule.AppID != "" {
		t.Fatal("app removal lifted global ban", result, err)
	}
	clear, err := Remove(removed.State, RemoveRequest{Service: "comment", Reason: "appeal approved", Actor: actor}, now)
	if err != nil || clear.State.Version != 4 || len(clear.State.Rules) != 0 || clear.ExpectedVersion != 3 {
		t.Fatal(clear, err)
	}
	before := clear.State.Clone()
	noop, err := Remove(clear.State, RemoveRequest{Service: "comment", Reason: "retry", Actor: actor}, now)
	if err != nil || len(noop.AuditEvents) != 0 || !reflect.DeepEqual(noop.State, before) {
		t.Fatal(noop, err)
	}
}

func TestRestrictionRejectsMalformedStateAndWrites(t *testing.T) {
	s, actor, now := fixture(t)
	r := DisableRequest{AppID: "forum", Service: "comment", Level: 1, Duration: time.Hour, Reason: "abuse", Actor: actor}
	for _, edit := range []func(*DisableRequest){
		func(r *DisableRequest) { r.Duration = -1 },
		func(r *DisableRequest) { r.Level = 0 },
		func(r *DisableRequest) { r.Service = " " },
		func(r *DisableRequest) { r.Actor.TenantID = "foreign" },
		func(r *DisableRequest) { r.Reason = "" },
	} {
		bad := r
		edit(&bad)
		if _, err := Disable(s, bad, now); err == nil {
			t.Fatal("bad write accepted")
		}
	}
	tr, err := Disable(s, r, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, edit := range []func(*State){
		func(s *State) { s.Version = 0 },
		func(s *State) { s.Rules = append(s.Rules, s.Rules[0]) },
		func(s *State) { s.Subject.ID = "" },
		func(s *State) { s.Rules[0].ExpiresAt = s.Rules[0].CreatedAt },
		func(s *State) { s.Rules[0].CreatedAt = now.Add(time.Minute) },
	} {
		bad := tr.State.Clone()
		edit(&bad)
		if _, err := Check(bad, "filtered", "read", 1, now); err == nil {
			t.Fatal("hidden corrupt state accepted")
		}
	}
	s.Version = math.MaxUint64
	if _, err := Disable(s, r, now); err == nil {
		t.Fatal("version overflow")
	}
}
