package example_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	core "authz-sdk"
	"authz-sdk/authn"
	ladonauthz "authz-sdk/authz/ladon"
	"authz-sdk/grant"
	"authz-sdk/middleware/httpauth"
	"authz-sdk/relationship"
	resourcecore "authz-sdk/resource"

	"github.com/ory/ladon"
	ladonmemory "github.com/ory/ladon/manager/memory"
)

func TestGrantLadonExplicitDenyAndRoleInheritance(t *testing.T) {
	ctx := context.Background()
	registry := core.NewRegistry()
	mustNoError(t, registry.RegisterCapability(core.Capability{Code: "orders", Name: "Orders"}))
	mustNoError(t, registry.RegisterPermission(core.Permission{Code: "order:read", Name: "Read", Capability: "orders"}))
	mustNoError(t, registry.RegisterPermission(core.Permission{Code: "order:cancel", Name: "Cancel", Capability: "orders", DependsOn: []string{"order:read"}}))
	grants := grant.NewMemoryStore()
	mustNoError(t, grants.PutRole(ctx, grant.Role{ID: "reader", TenantID: "tenant-1", Name: "Reader"}))
	mustNoError(t, grants.PutRole(ctx, grant.Role{ID: "manager", TenantID: "tenant-1", Name: "Manager", ParentIDs: []string{"reader"}}))
	mustNoError(t, grants.AttachPermission(ctx, grant.RolePermission{TenantID: "tenant-1", RoleID: "reader", Permission: "order:read"}))
	mustNoError(t, grants.AttachPermission(ctx, grant.RolePermission{TenantID: "tenant-1", RoleID: "manager", Permission: "order:cancel"}))
	mustNoError(t, grants.AssignRole(ctx, grant.SubjectRole{TenantID: "tenant-1", SubjectType: "user", SubjectID: "alice", RoleID: "manager"}))
	permissions, err := grants.EffectivePermissions(ctx, "tenant-1", "user", "alice", registry)
	if err != nil || len(permissions) != 2 {
		t.Fatalf("effective permissions=%v err=%v", permissions, err)
	}
	if err := grants.PutRole(ctx, grant.Role{ID: "reader", TenantID: "tenant-1", Name: "Reader", ParentIDs: []string{"manager"}}); !errors.Is(err, grant.ErrRoleCycle) {
		t.Fatalf("role cycle accepted: %v", err)
	}

	manager := ladonmemory.NewMemoryManager()
	engine := &ladon.Ladon{Manager: manager}
	authorizer, err := ladonauthz.New(engine, grants, registry)
	if err != nil {
		t.Fatal(err)
	}
	var _ core.Authorizer = authorizer
	principal := authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "tenant-1"}
	target := resourcecore.Resource{TenantID: "tenant-1", AppID: "orders", Kind: "order", ID: "42"}
	mustNoError(t, manager.Create(ctx, ladonauthz.NewTenantPolicy("allow", "tenant-1", ladonauthz.SubjectKey(principal), "order:read", target.URI(), ladon.AllowAccess)))
	decision, err := authorizer.Authorize(ctx, principal, "order:read", target)
	if err != nil || !decision.Allowed() {
		t.Fatalf("Ladon allow decision=%#v err=%v", decision, err)
	}
	pipeline, err := core.NewAuthorizationPipeline(authorizer, registry)
	mustNoError(t, err)
	secureDecision, err := pipeline.AuthorizeSecurity(ctx, authn.SecurityContext{Principal: principal, Credential: authn.CredentialContext{Scopes: []string{"order:read"}, Audience: []string{"orders"}}}, "order:read", target)
	if err != nil || !secureDecision.Allowed() {
		t.Fatalf("direct canonical Ladon integration: %+v %v", secureDecision, err)
	}
	mustNoError(t, manager.Create(ctx, ladonauthz.NewTenantPolicy("deny", "tenant-1", ladonauthz.SubjectKey(principal), "order:read", target.URI(), ladon.DenyAccess)))
	decision, err = authorizer.Authorize(ctx, principal, "order:read", target)
	if err != nil || decision.Allowed() || decision.Source != "ladon" {
		t.Fatalf("explicit deny decision=%#v err=%v", decision, err)
	}
	crossTenant, _ := authorizer.Authorize(ctx, principal, "order:read", resourcecore.Resource{TenantID: "other", Kind: "order", ID: "42"})
	if crossTenant.Allowed() || crossTenant.Source != "tenant" {
		t.Fatalf("cross-tenant Ladon decision=%#v", crossTenant)
	}
}

func TestRelationshipCaveatAndResourceSelectorThroughPipeline(t *testing.T) {
	now := time.Date(2026, 10, 31, 11, 0, 0, 0, time.UTC)
	schema := relationship.Schema{TenantID: "tenant-1", ObjectTypes: []relationship.ObjectTypeDefinition{
		{Name: "user"},
		{Name: "document", Relations: []relationship.RelationDefinition{{Name: "viewer", AllowedSubjects: []relationship.SubjectType{{Type: "user"}}}}, Permissions: []relationship.PermissionDefinition{{
			Name: "view", Rewrite: relationship.Rewrite{Kind: relationship.RewriteRelation, Relation: "viewer"},
		}}},
	}, Caveats: []relationship.CaveatDefinition{{Name: "corporate_network", Conditions: []relationship.Condition{{Key: "network", Type: relationship.ConditionString, Operator: relationship.ConditionIn, StringValues: []string{"corp", "vpn"}}}}}}
	if err := schema.Validate(); err != nil {
		t.Fatal(err)
	}
	tupleMachine := relationship.NewMachine(func() time.Time { return now })
	tuple := relationship.Tuple{TenantID: "tenant-1", Resource: relationship.Object{Type: "document", ID: "doc-1"}, Relation: "viewer", Subject: relationship.Subject{Type: "user", ID: "alice"}, Caveat: "corporate_network"}
	state, _, err := tupleMachine.AddTuple(relationship.State{}, schema, tuple, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := tupleMachine.AddTuple(state, schema, tuple, "admin"); !errors.Is(err, relationship.ErrConflict) {
		t.Fatalf("duplicate tuple accepted: %v", err)
	}
	snapshot, err := tupleMachine.Snapshot(state, schema, 8)
	if err != nil {
		t.Fatal(err)
	}
	selector := resourcecore.Selector{
		TenantIDs: []string{"tenant-1"}, AppIDs: []string{"docs-api"}, Kinds: []string{"document"}, Namespaces: []string{"finance"},
		Predicates: []resourcecore.Predicate{{Attribute: "region", Type: resourcecore.ValueString, Operator: resourcecore.OpEqual, StringValue: "cn"}},
	}
	contained, err := selector.Contains(resourcecore.Selector{TenantIDs: []string{"tenant-1"}, AppIDs: []string{"docs-api"}, Kinds: []string{"document"}, Namespaces: []string{"finance"}, IDs: []string{"doc-1"}, Predicates: selector.Predicates})
	if err != nil || !contained {
		t.Fatalf("selector containment=%v err=%v", contained, err)
	}
	intersection, err := selector.Intersect(resourcecore.Selector{TenantIDs: []string{"tenant-1"}, IDs: []string{"doc-1"}})
	if err != nil || len(intersection.IDs) != 1 {
		t.Fatalf("selector intersection=%#v err=%v", intersection, err)
	}

	pipeline, err := core.NewAuthorizationPipeline(allowAuthorizer{}, nil,
		core.WithAuthorizationClock(func() time.Time { return now }),
		core.WithResourceSelectorResolver(func(authn.Principal, string, resourcecore.Resource) ([]resourcecore.Selector, error) {
			return []resourcecore.Selector{selector}, nil
		}),
		core.WithRelationshipChecker(snapshot, func(subject authn.Principal, _ string, target resourcecore.Resource) (relationship.CheckRequest, error) {
			return relationship.CheckRequest{
				TenantID: subject.TenantID, Subject: relationship.Subject{Type: string(subject.Type), ID: subject.ID}, Resource: relationship.Object{Type: target.Kind, ID: target.ID}, Relation: "view",
				Context: map[string]any{"network": target.Attributes["network"]},
			}, nil
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	security := authn.SecurityContext{
		Principal:  authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "tenant-1"},
		Credential: authn.CredentialContext{Evidence: []authn.AuthenticationEvidence{{Method: authn.MethodBearer, Assurance: 1, AuthenticatedAt: time.Now().Add(-time.Minute)}}, ScopeUnrestricted: false, Scopes: []string{"documents:view"}, AudienceUnrestricted: false, Audience: []string{"docs-api"}, ExpiresAt: now.Add(time.Hour)},
	}
	manager := staticAuthenticationManager{result: authn.AuthenticatedContext(security)}
	resolve := func(request *http.Request) (resourcecore.Resource, error) {
		return resourcecore.Resource{Kind: "document", ID: "doc-1", TenantID: "tenant-1", AppID: "docs-api", Namespace: "finance", Attributes: map[string]any{"region": request.Header.Get("X-Region"), "network": request.Header.Get("X-Network")}}, nil
	}
	handler := httpauth.Authentication(manager, httpauth.RequestConfig{})(httpauth.RequireSecurity(pipeline, "documents:view", resolve, authn.StepUpRequirement{})(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		decision, ok := httpauth.DecisionFromContext(request.Context())
		if !ok || len(decision.RelationshipProof) != 1 {
			t.Fatalf("relationship proof missing: %#v", decision)
		}
		writer.WriteHeader(http.StatusNoContent)
	})))
	call := func(region, network string) int {
		request := httptest.NewRequest(http.MethodGet, "/documents/doc-1", nil)
		request.Header.Set("X-Region", region)
		request.Header.Set("X-Network", network)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response.Code
	}
	if status := call("cn", "corp"); status != http.StatusNoContent {
		t.Fatalf("allowed relationship status=%d", status)
	}
	if status := call("us", "corp"); status != http.StatusForbidden {
		t.Fatalf("selector mismatch status=%d", status)
	}
	if status := call("cn", "internet"); status != http.StatusForbidden {
		t.Fatalf("caveat mismatch status=%d", status)
	}
	if _, err := snapshot.Check(context.Background(), relationship.CheckRequest{TenantID: "other", Subject: relationship.Subject{Type: "user", ID: "alice"}, Resource: relationship.Object{Type: "document", ID: "doc-1"}, Relation: "view"}); !errors.Is(err, relationship.ErrInvalid) {
		t.Fatalf("relationship tenant boundary err=%v", err)
	}

	cycle := relationship.Snapshot{DefaultMaxDepth: 2, Tuples: []relationship.Tuple{
		{TenantID: "tenant-1", Resource: relationship.Object{Type: "group", ID: "a"}, Relation: "member", Subject: relationship.Subject{Type: "group", ID: "b"}, SubjectRelation: "member"},
		{TenantID: "tenant-1", Resource: relationship.Object{Type: "group", ID: "b"}, Relation: "member", Subject: relationship.Subject{Type: "group", ID: "a"}, SubjectRelation: "member"},
	}}
	cycleDecision, err := cycle.Check(context.Background(), relationship.CheckRequest{TenantID: "tenant-1", Subject: relationship.Subject{Type: "user", ID: "alice"}, Resource: relationship.Object{Type: "group", ID: "a"}, Relation: "member"})
	if err != nil || cycleDecision.Allowed {
		t.Fatalf("relationship cycle failed open: %#v err=%v", cycleDecision, err)
	}
}
