package authorization

import (
	"errors"
	"testing"
)

func TestMergeConstraints(t *testing.T) {
	merged, err := MergeConstraints([]Constraint{TenantConstraint("t1"), FieldAllow("id", "name"), FieldDeny("secret"), Limit(100)}, []Constraint{TenantConstraint("t1"), FieldAllow("name", "email"), FieldDeny("internal"), Limit(20)})
	if err != nil {
		t.Fatal(err)
	}
	if len(merged) != 4 {
		t.Fatalf("merged=%#v", merged)
	}
	if _, err := MergeConstraints([]Constraint{TenantConstraint("t1")}, []Constraint{TenantConstraint("t2")}); !errors.Is(err, ErrConstraintConflict) {
		t.Fatalf("err=%v", err)
	}
}
func TestNormalizeRejectsInvalidConstraint(t *testing.T) {
	if _, err := NormalizeConstraints([]Constraint{Limit(0)}); !errors.Is(err, ErrInvalidConstraint) {
		t.Fatalf("err=%v", err)
	}
	unknown := Constraint{Kind: "business_filter", Attributes: map[string]any{"expression": "active"}}
	if _, err := NormalizeConstraints([]Constraint{unknown}); !errors.Is(err, ErrInvalidConstraint) {
		t.Fatalf("err=%v", err)
	}
	registry, err := NewConstraintRegistry("business_filter")
	if err != nil {
		t.Fatal(err)
	}
	if values, err := NormalizeConstraintsWithRegistry([]Constraint{unknown}, registry); err != nil || len(values) != 1 {
		t.Fatalf("values=%#v err=%v", values, err)
	}
}

func TestConstraintConstructorsAndJSONShapes(t *testing.T) {
	values := []Constraint{ProjectConstraint("p1"), AttributeFilter("status", "eq", "active")}
	normalized, err := NormalizeConstraints(values)
	if err != nil || len(normalized) != 2 {
		t.Fatal(err)
	}
	jsonLike := Constraint{Kind: ConstraintFieldAllow, Attributes: map[string]any{"fields": []any{"id", "name"}}}
	if err := ValidateConstraint(jsonLike); err != nil {
		t.Fatal(err)
	}
	for _, max := range []any{int32(2), int64(3), float64(4)} {
		if err := ValidateConstraint(Constraint{Kind: ConstraintLimit, Attributes: map[string]any{"max": max}}); err != nil {
			t.Fatal(err)
		}
	}
}
