package compliance

import (
	"errors"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
)

func TestRetentionPlanningAndLifecycle(t *testing.T) {
	now := time.Date(2026, 10, 28, 8, 0, 0, 0, time.UTC)
	machine := NewMachine(func() time.Time { return now })
	state, _, err := machine.RegisterRetentionPolicy(State{}, RetentionPolicy{ID: "p", TenantID: "t", ResourceTypes: []string{"audit", "audit"}, Retention: 24 * time.Hour, Action: RetentionAnonymize}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	effects, _, err := machine.PlanRetention(state, "p", []RetentionTarget{
		{TenantID: "t", ResourceType: "audit", ResourceID: "old", CreatedAt: now.Add(-48 * time.Hour)},
		{TenantID: "t", ResourceType: "audit", ResourceID: "hold", CreatedAt: now.Add(-48 * time.Hour), LegalHold: true},
		{TenantID: "t", ResourceType: "audit", ResourceID: "new", CreatedAt: now},
	}, "system")
	if err != nil || len(effects) != 1 || effects[0].Type != EffectAnonymizeResource || effects[0].ResourceID != "old" {
		t.Fatalf("effects=%+v err=%v", effects, err)
	}
	state, _, err = machine.SetRetentionPolicyStatus(state, "p", StatusSuspended, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = machine.PlanRetention(state, "p", nil, "system"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected suspended policy rejection, got %v", err)
	}
	state, _, err = machine.SetRetentionPolicyStatus(state, "p", StatusActive, "admin")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = machine.SetRetentionPolicyStatus(state, "p", StatusRevoked, "admin")
	if err != nil || state.Policies[0].Status != StatusRevoked {
		t.Fatalf("state=%+v err=%v", state, err)
	}
}

func TestPrivacyDeletionRequiresHostProof(t *testing.T) {
	now := time.Date(2026, 10, 28, 8, 0, 0, 0, time.UTC)
	machine := NewMachine(func() time.Time { return now })
	request := PrivacyDeletionRequest{ID: "d", TenantID: "t", SubjectID: "u", Scopes: []ResourceScope{{ResourceType: "profile"}, {ResourceType: "sessions", ResourceIDs: []string{"s1"}}}, LegalHoldExceptions: []string{"billing-records"}, ExpiresAt: now.Add(time.Hour)}
	state, _, err := machine.BeginDeletion(State{}, request, "u")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = machine.DecideDeletion(state, "d", true, "privacy-officer")
	if err != nil {
		t.Fatal(err)
	}
	state, effects, _, err := machine.PrepareDeletion(state, "d", "system")
	if err != nil || len(effects) != 1 || effects[0].Type != EffectDeleteSubjectData || len(effects[0].LegalHoldExceptions) != 1 {
		t.Fatalf("effects=%+v err=%v", effects, err)
	}
	invalid := ExecutionProof{RequestID: "d", TenantID: "other", SubjectID: "u", ExecutionID: "exec", PreviousVersion: 1, NewVersion: 2, CompletedAt: now}
	if _, _, err = machine.ConfirmDeletion(state, "d", invalid, "system"); !errors.Is(err, ErrProofRequired) {
		t.Fatalf("expected proof rejection, got %v", err)
	}
	invalid.TenantID = "t"
	state, _, err = machine.ConfirmDeletion(state, "d", invalid, "system")
	if err != nil || state.Deletions[0].Status != StatusCompleted {
		t.Fatalf("state=%+v err=%v", state, err)
	}
	if _, _, err = machine.ConfirmDeletion(state, "d", invalid, "system"); !errors.Is(err, ErrProofRequired) {
		t.Fatalf("expected duplicate confirmation rejection, got %v", err)
	}
}

func TestDeletionCancelDenyAndExpire(t *testing.T) {
	now := time.Date(2026, 10, 28, 8, 0, 0, 0, time.UTC)
	machine := NewMachine(func() time.Time { return now })
	newRequest := func(id string) PrivacyDeletionRequest {
		return PrivacyDeletionRequest{ID: id, TenantID: "t", SubjectID: "u", Scopes: []ResourceScope{{ResourceType: "profile"}}, ExpiresAt: now.Add(time.Minute)}
	}
	state, _, _ := machine.BeginDeletion(State{}, newRequest("cancel"), "u")
	state, _, err := machine.CancelDeletion(state, "cancel", "u")
	if err != nil || state.Deletions[0].Status != StatusCancelled {
		t.Fatalf("state=%+v err=%v", state, err)
	}
	state, _, _ = machine.BeginDeletion(state, newRequest("deny"), "u")
	state, _, err = machine.DecideDeletion(state, "deny", false, "officer")
	if err != nil || state.Deletions[1].Status != StatusDenied {
		t.Fatalf("state=%+v err=%v", state, err)
	}
	state, _, _ = machine.BeginDeletion(state, newRequest("expire"), "u")
	now = now.Add(2 * time.Minute)
	state, _, err = machine.Expire(state, "expire", "system")
	if err != nil || state.Deletions[2].Status != StatusExpired {
		t.Fatalf("state=%+v err=%v", state, err)
	}
}

func TestExportFailureRetryAndCompletion(t *testing.T) {
	now := time.Date(2026, 10, 28, 8, 0, 0, 0, time.UTC)
	machine := NewMachine(func() time.Time { return now })
	request := ComplianceExportRequest{ID: "e", TenantID: "t", SubjectID: "u", Scopes: []ResourceScope{{ResourceType: "audit"}}, Format: "JSON", ExpiresAt: now.Add(time.Hour)}
	state, _, err := machine.BeginExport(State{}, request, "u")
	if err != nil {
		t.Fatal(err)
	}
	state, _, _ = machine.DecideExport(state, "e", true, "officer")
	state, effects, _, err := machine.PrepareExport(state, "e", "system")
	if err != nil || len(effects) != 1 || effects[0].Type != EffectGenerateExport || effects[0].Format != "json" {
		t.Fatalf("effects=%+v err=%v", effects, err)
	}
	state, _, err = machine.FailExport(state, "e", "system")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = machine.RetryExport(state, "e", "officer")
	if err != nil {
		t.Fatal(err)
	}
	state, _, _, err = machine.PrepareExport(state, "e", "system")
	if err != nil {
		t.Fatal(err)
	}
	proof := ExportProof{RequestID: "e", TenantID: "t", ArtifactRef: "object://exports/e", PreviousVersion: 1, NewVersion: 2, CompletedAt: now}
	state, _, err = machine.ConfirmExport(state, "e", proof, "system")
	if err != nil || state.Exports[0].Status != StatusCompleted || state.Exports[0].ArtifactRef == "" {
		t.Fatalf("state=%+v err=%v", state, err)
	}
}

func TestAuditReportContainsOnlyAggregates(t *testing.T) {
	from := time.Date(2026, 10, 28, 0, 0, 0, 0, time.UTC)
	report, err := BuildAuditReport("t", from, from.Add(24*time.Hour), []audit.Event{
		{TenantID: "t", Category: audit.CategoryAuthorization, Action: "authorize", Outcome: audit.OutcomeSuccess, At: from.Add(time.Hour), Details: map[string]string{"secret": "must-not-copy"}},
		{TenantID: "t", Category: audit.CategoryKey, Action: "key.revoke", Outcome: audit.OutcomeSuccess, At: from.Add(2 * time.Hour)},
		{TenantID: "other", Category: audit.CategoryKey, Action: "ignored", Outcome: audit.OutcomeFailure, At: from.Add(time.Hour)},
	})
	if err != nil || report.Total != 2 || report.HighRisk != 1 || report.ByAction["authorize"] != 1 {
		t.Fatalf("report=%+v err=%v", report, err)
	}
}

func TestExportExpiration(t *testing.T) {
	now := time.Date(2026, 10, 28, 8, 0, 0, 0, time.UTC)
	machine := NewMachine(func() time.Time { return now })
	state, _, err := machine.BeginExport(State{}, ComplianceExportRequest{ID: "expire-export", TenantID: "t", Scopes: []ResourceScope{{ResourceType: "audit"}}, Format: "csv", ExpiresAt: now.Add(time.Minute)}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = machine.DecideExport(state, "expire-export", true, "officer")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	state, _, err = machine.Expire(state, "expire-export", "system")
	if err != nil || state.Exports[0].Status != StatusExpired {
		t.Fatalf("state=%+v err=%v", state, err)
	}
	if _, err = BuildAuditReport("", now, now.Add(time.Hour), nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected invalid report rejection, got %v", err)
	}
}
