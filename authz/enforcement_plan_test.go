package authorization

import (
	"errors"
	"reflect"
	"testing"
)

func TestBuildEnforcementPlanMergesTypedConstraints(t *testing.T) {
	plan, err := BuildEnforcementPlan(
		[]Constraint{TenantConstraint("t1"), ProjectConstraint("p1"), AttributeFilter("status", "eq", "active"), FieldAllow("id", "name"), FieldDeny("secret"), Limit(100)},
		[]Constraint{TenantConstraint("t1"), AttributeFilter("region", "in", "eu", "us"), FieldAllow("name", "email"), FieldDeny("internal"), Limit(20)},
	)
	if err != nil {
		t.Fatal(err)
	}
	if plan.TenantID != "t1" || plan.ProjectID != "p1" || plan.Limit != 20 || !reflect.DeepEqual(plan.FieldAllow, []string{"name"}) || !reflect.DeepEqual(plan.FieldDeny, []string{"internal", "secret"}) || len(plan.Filters) != 2 {
		t.Fatalf("plan=%#v", plan)
	}
}

func TestBuildEnforcementPlanFailsClosed(t *testing.T) {
	if _, err := BuildEnforcementPlan([]Constraint{TenantConstraint("t1")}, []Constraint{TenantConstraint("t2")}); !errors.Is(err, ErrConstraintConflict) {
		t.Fatalf("tenant conflict err=%v", err)
	}
	unknown := Constraint{Kind: "business_filter", Attributes: map[string]any{"expression": "active"}}
	if _, err := BuildEnforcementPlan([]Constraint{unknown}); !errors.Is(err, ErrInvalidConstraint) {
		t.Fatalf("unknown err=%v", err)
	}
	if _, err := (Decision{Effect: EffectModify}).EnforcementPlan(); !errors.Is(err, ErrInvalidConstraint) {
		t.Fatalf("empty modify err=%v", err)
	}
	if _, err := (Decision{Effect: EffectAllow, Constraints: []Constraint{Limit(1)}}).EnforcementPlan(); !errors.Is(err, ErrInvalidConstraint) {
		t.Fatalf("allow constraints err=%v", err)
	}
	if _, err := BuildEnforcementPlan([]Constraint{AttributeFilter("status", "unknown", "active")}); !errors.Is(err, ErrInvalidConstraint) {
		t.Fatalf("unknown filter operator err=%v", err)
	}
	if err := (EnforcementPlan{FieldDeny: []string{"secret", "secret"}}).Validate(nil); !errors.Is(err, ErrInvalidConstraint) {
		t.Fatalf("non-canonical plan err=%v", err)
	}
}

func TestEnforcementPlanExtensionsRequireExplicitRegistry(t *testing.T) {
	registry, err := NewConstraintRegistry("business_filter")
	if err != nil {
		t.Fatal(err)
	}
	constraint := Constraint{Kind: "business_filter", Attributes: map[string]any{"expression": "active", "values": []string{"a"}, "nested": map[string]any{"enabled": true}}}
	plan, err := BuildEnforcementPlanWithRegistry(registry, []Constraint{constraint})
	if err != nil || len(plan.Extensions) != 1 {
		t.Fatalf("plan=%#v err=%v", plan, err)
	}
	clone := plan.Clone()
	clone.Extensions[0].Attributes["expression"] = "changed"
	clone.Extensions[0].Attributes["values"].([]string)[0] = "changed"
	clone.Extensions[0].Attributes["nested"].(map[string]any)["enabled"] = false
	if plan.Extensions[0].Attributes["expression"] != "active" || plan.Extensions[0].Attributes["values"].([]string)[0] != "a" || plan.Extensions[0].Attributes["nested"].(map[string]any)["enabled"] != true {
		t.Fatal("clone shares extension state")
	}
}
