package loginstate

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func testMetadata() PlanMetadata {
	s, _ := testRoots()
	return PlanMetadata{SchemaVersion: SchemaVersion, OperationID: "operation", Kind: Login, Scope: s.Binding.Scope(), RequestFingerprint: strings.Repeat("a", 64), CreatedAt: s.CreatedAt, ExpectedVersions: []VersionGuard{
		{Scope: s.Binding.Scope(), Kind: AccountSecurity, ID: "account", Exists: true, Version: 1},
		{Scope: s.Binding.Scope(), Kind: AdmissionGroup, ID: "all", Exists: false},
	}, ReadGuards: []ReadGuard{{Binding: s.Binding, AccountEnabled: true, ClientEnabled: true, AppEnabled: true, CurrentAuthVersion: 1, NotAfter: s.ExpiresAt}}}
}

func TestPlanMetadataValidationAndIsolation(t *testing.T) {
	m := testMetadata()
	before := m.Clone()
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []OperationKind{RevokeApp, RevokeAllOthers} {
		candidate := m.Clone()
		candidate.Kind = kind
		if err := candidate.Validate(); err != nil {
			t.Fatalf("kind %q rejected: %v", kind, err)
		}
	}
	cases := map[string]func(*PlanMetadata){
		"schema":              func(m *PlanMetadata) { m.SchemaVersion++ },
		"operation":           func(m *PlanMetadata) { m.OperationID = "" },
		"kind":                func(m *PlanMetadata) { m.Kind = "unknown" },
		"scope":               func(m *PlanMetadata) { m.Scope.TenantID = "" },
		"fingerprint":         func(m *PlanMetadata) { m.RequestFingerprint = "secret request" },
		"hex":                 func(m *PlanMetadata) { m.RequestFingerprint = strings.Repeat("z", 64) },
		"time":                func(m *PlanMetadata) { m.CreatedAt = time.Time{} },
		"no guards":           func(m *PlanMetadata) { m.ExpectedVersions = nil },
		"foreign guard":       func(m *PlanMetadata) { m.ExpectedVersions[0].Scope.TenantID = "other" },
		"unknown aggregate":   func(m *PlanMetadata) { m.ExpectedVersions[0].Kind = "other" },
		"duplicate":           func(m *PlanMetadata) { m.ExpectedVersions = append(m.ExpectedVersions, m.ExpectedVersions[0]) },
		"absent with version": func(m *PlanMetadata) { m.ExpectedVersions[1].Version = 1 },
		"existing zero":       func(m *PlanMetadata) { m.ExpectedVersions[0].Version = 0 },
		"foreign read":        func(m *PlanMetadata) { m.ReadGuards[0].Binding.TenantID = "other" },
		"future expiration":   func(m *PlanMetadata) { m.ReadGuards[0].NotAfter = m.CreatedAt },
		"disabled":            func(m *PlanMetadata) { m.ReadGuards[0].ClientEnabled = false },
		"stale":               func(m *PlanMetadata) { m.ReadGuards[0].CurrentAuthVersion++ },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			candidate := m.Clone()
			mutate(&candidate)
			if candidate.Validate() == nil {
				t.Fatal("invalid plan accepted")
			}
		})
	}
	if !reflect.DeepEqual(m, before) {
		t.Fatal("input mutated")
	}
	g := m.ReadGuards[0]
	if err := g.Validate(g.NotAfter.Add(-time.Nanosecond)); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(g.Validate(g.NotAfter), ErrSessionInactive) {
		t.Fatal("deadline not exclusive")
	}
	query := OperationLookup{Scope: m.Scope, OperationID: m.OperationID, RequestFingerprint: m.RequestFingerprint}
	if query.Validate() != nil {
		t.Fatal("valid lookup rejected")
	}
	query.Scope.TenantID = ""
	if query.Validate() == nil {
		t.Fatal("invalid lookup accepted")
	}
}

func TestPublicationRequiresExactFreshReceipt(t *testing.T) {
	m := testMetadata()
	digest := strings.Repeat("b", 64)
	r := CommitReceipt{OperationID: m.OperationID, PlanDigest: digest, Status: Committed, CommittedAt: m.CreatedAt}
	if err := r.CheckPublication(m, digest); err != nil {
		t.Fatal(err)
	}
	for status, want := range map[CommitStatus]error{Conflict: ErrCommitConflict, Rejected: ErrReauthenticationRequired, Unavailable: ErrUnavailable, Unknown: ErrCommitUnknown, "": ErrCommitUnknown, "invalid": ErrCommitUnknown} {
		candidate := r
		candidate.Status = status
		if !errors.Is(candidate.CheckPublication(m, digest), want) {
			t.Fatalf("wrong error for %q", status)
		}
	}
	for _, mutate := range []func(*CommitReceipt){
		func(r *CommitReceipt) { r.OperationID = "other" },
		func(r *CommitReceipt) { r.PlanDigest = strings.Repeat("c", 64) },
		func(r *CommitReceipt) { r.CommittedAt = time.Time{} },
		func(r *CommitReceipt) { r.CommittedAt = m.CreatedAt.Add(-time.Nanosecond) },
	} {
		candidate := r
		mutate(&candidate)
		if !errors.Is(candidate.CheckPublication(m, digest), ErrCommitUnknown) {
			t.Fatal("unbound receipt authorized publication")
		}
	}
	replay := r
	replay.Replayed = true
	if !errors.Is(replay.CheckPublication(m, digest), ErrReauthenticationRequired) {
		t.Fatal("replay authorized secrets")
	}
	if r.CheckPublication(m, "not a digest") == nil {
		t.Fatal("invalid digest accepted")
	}
}
