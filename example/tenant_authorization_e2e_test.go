package example_test

import (
	resourcecore "authz-sdk/resource"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	core "authz-sdk"
	"authz-sdk/authn"

	authorization "authz-sdk/authz"
	"authz-sdk/middleware/httpauth"
	"authz-sdk/tenant"
)

func TestTenantRBACABACEntitlementsAndHTTPAuthorization(t *testing.T) {
	now := time.Date(2026, 10, 31, 10, 0, 0, 0, time.UTC)
	registry := core.NewRegistry()
	mustNoError(t, registry.RegisterCapability(core.Capability{Code: "reports", Name: "Reports"}))
	mustNoError(t, registry.RegisterPermission(core.Permission{Code: "report:read", Name: "Read reports", Capability: "reports"}))
	mustNoError(t, registry.RegisterPermission(core.Permission{Code: "report:export", Name: "Export reports", Capability: "reports", DependsOn: []string{"report:read"}}))
	mustNoError(t, registry.RegisterPermission(core.Permission{Code: "report:admin", Name: "Admin reports", Capability: "reports", DependsOn: []string{"report:read"}}))
	mustNoError(t, registry.RegisterModule(core.Module{Code: "base", Name: "Base"}))
	mustNoError(t, registry.RegisterModule(core.Module{Code: "reporting", Name: "Reporting", DependsOn: []string{"base"}}))
	mustNoError(t, registry.RegisterFeature(core.Feature{Code: "report.view", Name: "View reports", Module: "base", Permissions: []string{"report:read"}}))
	mustNoError(t, registry.RegisterFeature(core.Feature{Code: "report.export", Name: "Export reports", Module: "reporting", Permissions: []string{"report:export"}, DependsOn: []string{"report.view"}}))
	expanded, err := registry.Expand("report:export")
	if err != nil || len(expanded) != 2 {
		t.Fatalf("permission closure=%v err=%v", expanded, err)
	}
	plan, conflicts, err := registry.PlanModuleRevocation([]string{"base", "reporting"}, []string{"base"}, false)
	if err != nil || len(plan) != 0 || len(conflicts) == 0 {
		t.Fatalf("unsafe module revocation plan=%v conflicts=%v err=%v", plan, conflicts, err)
	}

	machine, err := tenant.NewMachine(registry, tenant.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	state := tenant.State{}
	state, _, err = machine.CreateTenant(state, tenant.Tenant{ID: "acme", Name: "ACME"}, "platform")
	mustNoError(t, err)
	state, _, err = machine.EntitleModule(state, "acme", "reporting", "platform")
	mustNoError(t, err)
	state, _, err = machine.CreateProject(state, tenant.Project{ID: "p1", TenantID: "acme", Name: "Project One"}, "admin")
	mustNoError(t, err)
	state, _, err = machine.CreateProject(state, tenant.Project{ID: "p2", TenantID: "acme", Name: "Project Two"}, "admin")
	mustNoError(t, err)
	state, _, err = machine.PutRole(state, tenant.Role{
		ID: "analyst", TenantID: "acme", Name: "Analyst", Modules: []string{"reporting"},
		Policies: []tenant.Policy{
			{Permission: "report:export", Effect: tenant.EffectDeny, Conditions: []tenant.Condition{{Attribute: "resource.region", Operator: tenant.ConditionPrefix, Values: []string{"blocked"}}}},
			{Permission: "report:export", Effect: tenant.EffectModify, Constraints: []authorization.Constraint{authorization.Limit(10), authorization.FieldAllow("id", "total")}},
		},
	}, "admin")
	mustNoError(t, err)
	state, _, err = machine.PutRole(state, tenant.Role{ID: "project-admin", TenantID: "acme", Name: "Project Admin", Policies: []tenant.Policy{{
		Permission: "report:admin", Effect: tenant.EffectAllow, Conditions: []tenant.Condition{{Attribute: "subject.department", Operator: tenant.ConditionEqual, Values: []string{"finance"}}},
	}}}, "admin")
	mustNoError(t, err)
	state, _, err = machine.AssignRole(state, tenant.RoleAssignment{TenantID: "acme", SubjectType: "user", SubjectID: "alice", RoleID: "analyst", GrantedAt: now}, "admin")
	mustNoError(t, err)
	state, _, err = machine.AssignRole(state, tenant.RoleAssignment{TenantID: "acme", ProjectID: "p1", SubjectType: "user", SubjectID: "bob", RoleID: "project-admin", GrantedAt: now}, "admin")
	mustNoError(t, err)
	state, _, err = machine.AssignRole(state, tenant.RoleAssignment{TenantID: "acme", SubjectType: "user", SubjectID: "expired", RoleID: "analyst", ExpiresAt: now}, "admin")
	mustNoError(t, err)

	evaluator, _ := tenant.NewEvaluator(registry, tenant.WithEvaluationClock(func() time.Time { return now }))
	authorizer, _ := tenant.NewAuthorizer(evaluator, tenant.StateProviderFunc(func(_ context.Context, tenantID string) (tenant.State, error) {
		if tenantID != "acme" {
			return tenant.State{}, tenant.ErrNotFound
		}
		return state, nil
	}))
	pipeline, _ := core.NewAuthorizationPipeline(authorizer, registry, core.WithAuthorizationClock(func() time.Time { return now }))
	security := authn.SecurityContext{
		Principal:  authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "acme"},
		Credential: authn.CredentialContext{Kind: authn.CredentialBearer, Evidence: []authn.AuthenticationEvidence{{Method: authn.MethodBearer, Assurance: 1, AuthenticatedAt: now}}, ScopeUnrestricted: false, Scopes: []string{"report:export"}, AudienceUnrestricted: false, Audience: []string{"reports-api"}, ExpiresAt: now.Add(time.Hour)},
	}
	manager := staticAuthenticationManager{result: authn.AuthenticatedContext(security)}
	resolve := func(request *http.Request) (resourcecore.Resource, error) {
		return resourcecore.Resource{Kind: "report", ID: "r1", TenantID: request.Header.Get("X-Tenant"), ProjectID: "p1", AppID: "reports-api", Attributes: map[string]any{"region": request.Header.Get("X-Region")}}, nil
	}
	applier := &recordingConstraintApplier{}
	handler := httpauth.Authentication(manager, httpauth.RequestConfig{})(
		httpauth.RequireSecurityWithConstraints(pipeline, "report:export", resolve, authn.StepUpRequirement{}, applier)(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			resource, ok := httpauth.AuthorizedResourceFromContext(request.Context())
			if !ok || resource.Attributes["constraints_applied"] != "true" {
				t.Fatalf("constraints were not applied: %#v", resource)
			}
			writer.WriteHeader(http.StatusNoContent)
		})))
	call := func(tenantID, region string) int {
		request := httptest.NewRequest(http.MethodGet, "/reports/r1", nil)
		request.Header.Set("X-Tenant", tenantID)
		request.Header.Set("X-Region", region)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response.Code
	}
	if status := call("acme", "east"); status != http.StatusNoContent || len(applier.constraints) != 2 {
		t.Fatalf("allowed status=%d constraints=%#v", status, applier.constraints)
	}
	if status := call("acme", "blocked-secret"); status != http.StatusForbidden {
		t.Fatalf("explicit deny status=%d", status)
	}
	if status := call("other", "east"); status != http.StatusForbidden {
		t.Fatalf("cross-tenant status=%d", status)
	}

	withoutApplier := httpauth.Authentication(manager, httpauth.RequestConfig{})(
		httpauth.RequireSecurity(pipeline, "report:export", resolve, authn.StepUpRequirement{})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("Modify reached handler without enforcement") })))
	request := httptest.NewRequest(http.MethodGet, "/reports/r1", nil)
	request.Header.Set("X-Tenant", "acme")
	request.Header.Set("X-Region", "east")
	response := httptest.NewRecorder()
	withoutApplier.ServeHTTP(response, request)
	if response.Code != http.StatusPreconditionFailed {
		t.Fatalf("unenforced Modify status=%d", response.Code)
	}

	bob, err := evaluator.Authorize(state, authn.Principal{Type: authn.PrincipalUser, ID: "bob", TenantID: "acme", Attributes: map[string]any{"department": "finance"}}, "report:admin", resourcecore.Resource{Kind: "report", ID: "r1", TenantID: "acme", ProjectID: "p1"})
	if err != nil || !bob.Allowed() {
		t.Fatalf("project ABAC decision=%#v err=%v", bob, err)
	}
	bobWrongProject, _ := evaluator.Authorize(state, authn.Principal{Type: authn.PrincipalUser, ID: "bob", TenantID: "acme", Attributes: map[string]any{"department": "finance"}}, "report:admin", resourcecore.Resource{Kind: "report", ID: "r1", TenantID: "acme", ProjectID: "p2"})
	if bobWrongProject.Allowed() {
		t.Fatalf("project grant leaked: %#v", bobWrongProject)
	}
	expired, _ := evaluator.Authorize(state, authn.Principal{Type: authn.PrincipalUser, ID: "expired", TenantID: "acme"}, "report:read", resourcecore.Resource{Kind: "report", ID: "r1", TenantID: "acme"})
	if expired.Allowed() {
		t.Fatalf("expired assignment allowed: %#v", expired)
	}
	if _, _, err := machine.PutRole(state, tenant.Role{ID: "analyst", TenantID: "acme", Name: "Analyst", ParentIDs: []string{"analyst"}}, "admin"); !errors.Is(err, tenant.ErrInvalid) {
		t.Fatalf("role cycle accepted: %v", err)
	}
}

type recordingConstraintApplier struct{ constraints []authorization.Constraint }

func (a *recordingConstraintApplier) ApplyConstraints(_ context.Context, resource resourcecore.Resource, constraints []authorization.Constraint) (resourcecore.Resource, error) {
	a.constraints = append([]authorization.Constraint(nil), constraints...)
	if resource.Attributes == nil {
		resource.Attributes = map[string]any{}
	}
	resource.Attributes["constraints_applied"] = "true"
	return resource, nil
}

func mustNoError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
