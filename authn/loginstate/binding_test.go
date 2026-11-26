package loginstate

import (
	"errors"
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

func testBinding() Binding {
	return Binding{SchemaVersion: SchemaVersion, Issuer: "https://issuer.example", TenantID: "tenant", SubjectType: "user", SubjectID: "alice", AppID: "bank", ClientID: "ios", SessionID: "session", FamilyID: "family", AuthVersion: 1}
}

func TestBindingValidationAndExactMatch(t *testing.T) {
	original := testBinding()
	if err := original.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := original.Match(original); err != nil {
		t.Fatal(err)
	}
	typ := reflect.TypeOf(original)
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Name
		t.Run(name, func(t *testing.T) {
			for _, empty := range []bool{false, true} {
				changed := original
				f := reflect.ValueOf(&changed).Elem().FieldByName(name)
				if empty {
					f.SetZero()
				} else if f.Kind() == reflect.String {
					f.SetString(f.String() + "-other")
				} else {
					f.SetUint(f.Uint() + 1)
				}
				if !errors.Is(original.Match(changed), ErrBindingInvalid) {
					t.Fatalf("accepted mismatch: %s empty=%v", name, empty)
				}
				if empty && changed.Validate() == nil {
					t.Fatalf("accepted empty: %s", name)
				}
			}
		})
	}
	for _, value := range []string{" alice", "alice ", "alice\n", "ali\x00ce"} {
		changed := original
		changed.SubjectID = value
		if changed.Validate() == nil {
			t.Fatal("accepted noncanonical ID")
		}
	}
	if original != testBinding() {
		t.Fatal("mutated binding")
	}
	if sdkerr.CodeOf(ErrBindingInvalid) != sdkerr.CodeLoginBindingInvalid || sdkerr.ClassOf(ErrBindingInvalid) != sdkerr.ClassUnauthenticated {
		t.Fatal("unstable error contract")
	}
}

func TestAuthVersionConversions(t *testing.T) {
	for _, v := range []int64{math.MinInt64, -1, 0} {
		if _, err := AuthVersionFromLegacy(v); err == nil {
			t.Fatalf("accepted %d", v)
		}
	}
	for _, v := range []uint64{0, math.MaxInt64 + 1, math.MaxUint64} {
		if _, err := AuthVersionToLegacy(v); err == nil {
			t.Fatalf("accepted %d", v)
		}
	}
	for _, v := range []int64{1, 7, math.MaxInt64} {
		n, err := AuthVersionFromLegacy(v)
		if err != nil {
			t.Fatal(err)
		}
		back, err := AuthVersionToLegacy(n)
		if err != nil || back != v {
			t.Fatal("version did not round trip")
		}
	}
	for _, v := range []uint64{0, math.MaxUint64} {
		if _, err := NextAuthVersion(v); err == nil {
			t.Fatal("invalid increment accepted")
		}
	}
	if next, err := NextAuthVersion(1); next != 2 || err != nil {
		t.Fatal(next, err)
	}
}

func testRoots() (SessionRoot, FamilyRoot) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	b := testBinding()
	return SessionRoot{Binding: b, Version: 1, PlatformClass: "ios", CreatedAt: now, LastSeenAt: now, AuthenticatedAt: now, ExpiresAt: now.Add(time.Hour), AbsoluteExpiresAt: now.Add(time.Hour)}, FamilyRoot{Binding: b, Version: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
}

func TestStableRootsAndImmutableFamily(t *testing.T) {
	s, f := testRoots()
	if err := s.MatchFamily(f); err != nil {
		t.Fatal(err)
	}
	next := s
	next.Version++
	next.LastSeenAt = next.LastSeenAt.Add(time.Minute)
	if err := s.ValidateSuccessor(next); err != nil {
		t.Fatal(err)
	}
	mutations := map[string]func(*SessionRoot){
		"id":         func(v *SessionRoot) { v.Binding.SessionID = "new" },
		"family":     func(v *SessionRoot) { v.Binding.FamilyID = "new" },
		"creation":   func(v *SessionRoot) { v.CreatedAt = v.CreatedAt.Add(-time.Minute) },
		"auth":       func(v *SessionRoot) { v.AuthenticatedAt = v.AuthenticatedAt.Add(-time.Minute) },
		"expiry":     func(v *SessionRoot) { v.ExpiresAt = v.ExpiresAt.Add(-time.Minute) },
		"absolute":   func(v *SessionRoot) { v.AbsoluteExpiresAt = v.AbsoluteExpiresAt.Add(time.Minute) },
		"platform":   func(v *SessionRoot) { v.PlatformClass = "android" },
		"regression": func(v *SessionRoot) { v.LastSeenAt = v.CreatedAt.Add(-time.Minute) },
		"version":    func(v *SessionRoot) { v.Version = 1 },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			candidate := next
			mutate(&candidate)
			if s.ValidateSuccessor(candidate) == nil {
				t.Fatal("accepted changed stable root")
			}
		})
	}
	revoked := next
	revoked.Revoked = true
	if err := s.ValidateSuccessor(revoked); err != nil {
		t.Fatal(err)
	}
	resurrected := revoked
	resurrected.Version++
	resurrected.Revoked = false
	if revoked.ValidateSuccessor(resurrected) == nil {
		t.Fatal("resurrected session")
	}
	fnext := f
	fnext.Version++
	if err := f.ValidateSuccessor(fnext); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*FamilyRoot){
		func(v *FamilyRoot) { v.Binding.ClientID = "other" }, func(v *FamilyRoot) { v.Binding.SessionID = "other" },
		func(v *FamilyRoot) { v.ExpiresAt = v.ExpiresAt.Add(time.Minute) }, func(v *FamilyRoot) { v.CreatedAt = v.CreatedAt.Add(-time.Minute) },
	} {
		candidate := fnext
		mutate(&candidate)
		if f.ValidateSuccessor(candidate) == nil {
			t.Fatal("accepted family reassignment/lifetime change")
		}
	}
	f.Revoked = true
	fnext = f
	fnext.Version++
	fnext.Revoked = false
	if f.ValidateSuccessor(fnext) == nil {
		t.Fatal("resurrected family")
	}
	foreign := f
	foreign.Binding.TenantID = "foreign"
	if s.MatchFamily(foreign) == nil {
		t.Fatal("cross-tenant family")
	}
	late := f
	late.ExpiresAt = s.ExpiresAt.Add(time.Second)
	if s.MatchFamily(late) == nil {
		t.Fatal("family outlives session")
	}
}
