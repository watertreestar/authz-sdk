package example_test

import (
	resourcecore "authz-sdk/resource"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	core "authz-sdk"
	"authz-sdk/audit"
	"authz-sdk/authn"
	"authz-sdk/compliance"
	"authz-sdk/middleware/httpauth"
	"authz-sdk/risk"
)

type riskBearerVerifier struct{ now time.Time }

func (v riskBearerVerifier) VerifyBearer(_ context.Context, token, audience string) (authn.BearerIdentity, error) {
	methods := []authn.AuthMethod{authn.MethodPassword}
	assurance := 1
	if token == "step-up-token" {
		methods = append(methods, authn.MethodTOTP, authn.MethodWebAuthn)
		assurance = 3
	} else if token != "basic-token" {
		return authn.BearerIdentity{}, authn.ErrInvalidCredentials
	}
	return authn.BearerIdentity{
		Principal: authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "acme"},
		Scopes:    []string{"payment:approve"}, Audience: []string{audience}, TokenID: token,
		ExpiresAt: v.now.Add(time.Hour), AuthenticatedAt: v.now, Methods: methods, Assurance: assurance,
	}, nil
}

func TestRiskDecisionDrivesSensitiveHTTPHandlerStepUp(t *testing.T) {
	now := time.Date(2026, 10, 31, 16, 0, 0, 0, time.UTC)
	policy := risk.DefaultPolicy()
	lowSignals := risk.Signals{TenantID: "acme", AccountID: "alice", Device: risk.Device{ID: "known", Known: true, Trusted: true}}
	low, err := risk.Evaluate(lowSignals, policy)
	mustNoError(t, err)
	if low.Effect != risk.EffectAllow || low.Level != risk.LevelLow {
		t.Fatalf("low-risk decision=%#v", low)
	}
	stepSignals := risk.Signals{TenantID: "acme", AccountID: "alice", Device: risk.Device{ID: "new-device"}}
	step, err := risk.Evaluate(stepSignals, policy)
	mustNoError(t, err)
	if step.Effect != risk.EffectStepUp || len(step.RequiredMethods) != 2 {
		t.Fatalf("step-up decision=%#v", step)
	}
	denySignals := lowSignals
	denySignals.CredentialLeaked = true
	deny, err := risk.Evaluate(denySignals, policy)
	mustNoError(t, err)
	if deny.Effect != risk.EffectDeny || deny.Level != risk.LevelCritical || deny.AuditEvent(denySignals, "risk-engine", now).Outcome != audit.OutcomeDenied {
		t.Fatalf("deny decision=%#v", deny)
	}

	bearer, err := authn.NewBearerAuthenticator(riskBearerVerifier{now: now})
	mustNoError(t, err)
	manager, err := authn.NewManagerWithOptions(authn.ModeFirst, []authn.Authenticator{bearer}, authn.WithManagerClock(func() time.Time { return now }))
	mustNoError(t, err)
	pipeline, err := core.NewAuthorizationPipeline(allowAuthorizer{}, nil, core.WithAuthorizationClock(func() time.Time { return now }))
	mustNoError(t, err)
	handler := httpauth.Authentication(manager, httpauth.RequestConfig{
		TenantID: "acme", ExpectedAudience: "payments-api",
		ResolveRequiredMethods: func(request *http.Request) ([]authn.AuthMethod, error) {
			signals := lowSignals
			if request.Header.Get("X-Device-Risk") == "new" {
				signals = stepSignals
			}
			decision, evaluationErr := risk.Evaluate(signals, policy)
			if evaluationErr != nil {
				return nil, evaluationErr
			}
			if decision.Effect == risk.EffectStepUp {
				return decision.RequiredMethods, nil
			}
			return nil, nil
		},
	})(httpauth.RequireSecurity(pipeline, "payment:approve", func(*http.Request) (resourcecore.Resource, error) {
		return resourcecore.Resource{Kind: "payment", ID: "payment-1", TenantID: "acme", AppID: "payments-api"}, nil
	}, authn.StepUpRequirement{})(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	})))
	call := func(token, deviceRisk string) int {
		request := httptest.NewRequest(http.MethodPost, "https://payments.example/payments/1/approve", nil)
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("X-Device-Risk", deviceRisk)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response.Code
	}
	if status := call("basic-token", "known"); status != http.StatusNoContent {
		t.Fatalf("low-risk request status=%d", status)
	}
	if status := call("basic-token", "new"); status != http.StatusUnauthorized {
		t.Fatalf("missing step-up status=%d", status)
	}
	if status := call("step-up-token", "new"); status != http.StatusNoContent {
		t.Fatalf("completed step-up status=%d", status)
	}
}

func TestComplianceRetentionDeletionExportAndAggregateReport(t *testing.T) {
	now := time.Date(2026, 10, 31, 17, 0, 0, 0, time.UTC)
	machine := compliance.NewMachine(func() time.Time { return now })
	state, _, err := machine.RegisterRetentionPolicy(compliance.State{}, compliance.RetentionPolicy{
		ID: "audit-retention", TenantID: "acme", ResourceTypes: []string{"audit"}, Retention: 24 * time.Hour, Action: compliance.RetentionAnonymize,
	}, "privacy-admin")
	mustNoError(t, err)
	effects, _, err := machine.PlanRetention(state, "audit-retention", []compliance.RetentionTarget{
		{TenantID: "acme", ResourceType: "audit", ResourceID: "old-event", CreatedAt: now.Add(-48 * time.Hour)},
		{TenantID: "acme", ResourceType: "audit", ResourceID: "legal-hold", CreatedAt: now.Add(-48 * time.Hour), LegalHold: true},
		{TenantID: "acme", ResourceType: "audit", ResourceID: "recent", CreatedAt: now},
	}, "retention-worker")
	mustNoError(t, err)
	if len(effects) != 1 || effects[0].Type != compliance.EffectAnonymizeResource || effects[0].ResourceID != "old-event" {
		t.Fatalf("retention effects=%#v", effects)
	}

	state, _, err = machine.BeginDeletion(state, compliance.PrivacyDeletionRequest{
		ID: "deletion-1", TenantID: "acme", SubjectID: "alice",
		Scopes:              []compliance.ResourceScope{{ResourceType: "profile"}, {ResourceType: "sessions", ResourceIDs: []string{"session-1"}}},
		LegalHoldExceptions: []string{"billing-records"}, ExpiresAt: now.Add(time.Hour),
	}, "alice")
	mustNoError(t, err)
	state, _, err = machine.DecideDeletion(state, "deletion-1", true, "privacy-officer")
	mustNoError(t, err)
	state, effects, _, err = machine.PrepareDeletion(state, "deletion-1", "deletion-worker")
	mustNoError(t, err)
	if len(effects) != 1 || effects[0].Type != compliance.EffectDeleteSubjectData || len(effects[0].LegalHoldExceptions) != 1 {
		t.Fatalf("deletion effects=%#v", effects)
	}
	badProof := compliance.ExecutionProof{RequestID: "deletion-1", TenantID: "other", SubjectID: "alice", ExecutionID: "execution-1", PreviousVersion: 1, NewVersion: 2, CompletedAt: now}
	if _, _, err := machine.ConfirmDeletion(state, "deletion-1", badProof, "deletion-worker"); !errors.Is(err, compliance.ErrProofRequired) {
		t.Fatalf("invalid deletion proof accepted: %v", err)
	}
	proof := badProof
	proof.TenantID = "acme"
	state, _, err = machine.ConfirmDeletion(state, "deletion-1", proof, "deletion-worker")
	mustNoError(t, err)
	if state.Deletions[0].Status != compliance.StatusCompleted {
		t.Fatalf("deletion state=%#v", state.Deletions[0])
	}

	state, _, err = machine.BeginExport(state, compliance.ComplianceExportRequest{
		ID: "export-1", TenantID: "acme", SubjectID: "alice", Scopes: []compliance.ResourceScope{{ResourceType: "audit"}}, Format: "JSON", ExpiresAt: now.Add(time.Hour),
	}, "alice")
	mustNoError(t, err)
	state, _, err = machine.DecideExport(state, "export-1", true, "privacy-officer")
	mustNoError(t, err)
	state, effects, _, err = machine.PrepareExport(state, "export-1", "export-worker")
	mustNoError(t, err)
	if len(effects) != 1 || effects[0].Type != compliance.EffectGenerateExport || effects[0].Format != "json" {
		t.Fatalf("export effects=%#v", effects)
	}
	state, _, err = machine.FailExport(state, "export-1", "export-worker")
	mustNoError(t, err)
	state, _, err = machine.RetryExport(state, "export-1", "privacy-officer")
	mustNoError(t, err)
	state, _, _, err = machine.PrepareExport(state, "export-1", "export-worker")
	mustNoError(t, err)
	state, _, err = machine.ConfirmExport(state, "export-1", compliance.ExportProof{
		RequestID: "export-1", TenantID: "acme", ArtifactRef: "object://compliance/export-1", PreviousVersion: 1, NewVersion: 2, CompletedAt: now,
	}, "export-worker")
	mustNoError(t, err)
	if state.Exports[0].Status != compliance.StatusCompleted || state.Exports[0].ArtifactRef == "" {
		t.Fatalf("export state=%#v", state.Exports[0])
	}

	report, err := compliance.BuildAuditReport("acme", now.Add(-time.Hour), now.Add(time.Hour), []audit.Event{
		{TenantID: "acme", Category: audit.CategoryAuthentication, Action: "authenticate", Outcome: audit.OutcomeSuccess, At: now, Details: map[string]string{"token": "secret-token-value", "verifier": "secret-verifier"}},
		{TenantID: "acme", Category: audit.CategoryKey, Action: "key.revoke", Outcome: audit.OutcomeSuccess, At: now},
		{TenantID: "other", Category: audit.CategoryKey, Action: "ignored", Outcome: audit.OutcomeFailure, At: now},
	})
	mustNoError(t, err)
	if report.Total != 2 || report.HighRisk != 1 || report.ByAction["authenticate"] != 1 {
		t.Fatalf("audit aggregate=%#v", report)
	}
	serialized, err := json.Marshal(report)
	mustNoError(t, err)
	if strings.Contains(string(serialized), "secret-token-value") || strings.Contains(string(serialized), "secret-verifier") {
		t.Fatalf("aggregate report leaked audit details: %s", serialized)
	}
}
