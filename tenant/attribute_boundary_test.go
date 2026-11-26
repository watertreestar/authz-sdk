package tenant

import (
	authn "github.com/watertreestar/authz-sdk/authn"
	resourcecore "github.com/watertreestar/authz-sdk/resource"

	core "github.com/watertreestar/authz-sdk"
	"testing"
)

func TestABACReservedAttributesCannotBeOverridden(t *testing.T) {
	subject := authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "acme", Attributes: map[string]any{"id": "admin", "type": "service", "department": "finance"}}
	resource := resourcecore.Resource{ID: "real", Kind: "report", TenantID: "acme", ProjectID: "p1", AppID: "app", Namespace: "ns", Name: "name", Attributes: map[string]any{"id": "fake", "type": "fake", "tenant_id": "other", "project_id": "other", "app_id": "other", "namespace": "other", "name": "other", "region": "east"}}
	attrs := decisionAttributes(subject, resource)
	expected := map[string]string{"tenant_id": "acme", "subject.id": "alice", "subject.type": "user", "subject.department": "finance", "resource.id": "real", "resource.type": "report", "resource.tenant_id": "acme", "resource.project_id": "p1", "resource.app_id": "app", "resource.namespace": "ns", "resource.name": "name", "resource.region": "east"}
	for key, want := range expected {
		if attrs[key] != want {
			t.Errorf("%s=%q want %q", key, attrs[key], want)
		}
	}
	evaluator, err := NewEvaluator(core.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	state := State{Tenants: []Tenant{{ID: "acme", Status: StatusActive}}, Roles: []Role{{ID: "role", TenantID: "acme", Policies: []Policy{{Permission: "report:admin", Effect: EffectAllow, Conditions: []Condition{{Attribute: "subject.id", Operator: ConditionEqual, Values: []string{"admin"}}}}}}}, Assignments: []RoleAssignment{{TenantID: "acme", SubjectType: "user", SubjectID: "alice", RoleID: "role"}}}
	decision, err := evaluator.Authorize(state, subject, "report:admin", resourcecore.Resource{ID: "real", TenantID: "acme"})
	if err != nil || decision.Allowed() {
		t.Fatalf("forged identity allowed: decision=%+v err=%v", decision, err)
	}
}
