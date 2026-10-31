package resource

import (
	"errors"
	"testing"
)

func TestResourceValidationAndURI(t *testing.T) {
	if err := (Resource{}).Validate(); err == nil {
		t.Fatal("empty resource should fail validation")
	}
	if err := (Resource{Kind: "order"}).Validate(); err == nil {
		t.Fatal("resource without id should fail validation")
	}
	resource := Resource{TenantID: "tenant/a", AppID: "orders", Kind: "order item", Namespace: "sales", Name: "primary", ID: "o/1"}
	if err := resource.Validate(); err != nil {
		t.Fatal(err)
	}
	want := "resource://tenant%2Fa/orders/order%20item/sales/primary/o%2F1"
	if got := resource.URI(); got != want {
		t.Fatalf("URI() = %q, want %q", got, want)
	}
	resource.Scheme = "iam"
	if got := resource.URI(); got[:6] != "iam://" {
		t.Fatalf("custom scheme URI() = %q", got)
	}
}

func TestSelectorNormalizeMatchContainsAndIntersect(t *testing.T) {
	selector := Selector{Kinds: []string{"order"}, TenantIDs: []string{"tenant-1", " tenant-1 "}, AppIDs: []string{"orders"}, Namespaces: []string{"sales"}, IDs: []string{"o-1", "o-2"}, Predicates: []Predicate{
		{Attribute: "region", Type: ValueString, Operator: OpEqual, StringValue: "cn"},
		{Attribute: "amount", Type: ValueNumber, Operator: OpAtLeast, NumberValue: 100},
		{Attribute: "active", Type: ValueBool, Operator: OpEqual, BoolValue: true},
		{Attribute: "labels", Type: ValueStringSet, Operator: OpContainsAll, StringValues: []string{"paid", "trusted"}},
	}}
	resource := Resource{TenantID: "tenant-1", AppID: "orders", Kind: "order", Namespace: "sales", ID: "o-1", Attributes: map[string]any{"region": "cn", "amount": 120, "active": true, "labels": []string{"paid", "trusted", "priority"}}}
	matched, err := selector.Match(resource)
	if err != nil || !matched {
		t.Fatalf("matched=%v err=%v", matched, err)
	}
	resource.Attributes["amount"] = "120"
	if matched, err = selector.Match(resource); err != nil || matched {
		t.Fatalf("typed mismatch must fail closed: matched=%v err=%v", matched, err)
	}
	inner := Selector{TenantIDs: []string{"tenant-1"}, AppIDs: []string{"orders"}, Kinds: []string{"order"}, Namespaces: []string{"sales"}, IDs: []string{"o-1"}, Predicates: selector.Predicates}
	contains, err := selector.Contains(inner)
	if err != nil || !contains {
		t.Fatalf("contains=%v err=%v", contains, err)
	}
	intersection, err := selector.Intersect(Selector{TenantIDs: []string{"tenant-1"}, IDs: []string{"o-1"}})
	if err != nil || len(intersection.IDs) != 1 || intersection.IDs[0] != "o-1" {
		t.Fatalf("intersection=%+v err=%v", intersection, err)
	}
	if _, err = selector.Intersect(Selector{TenantIDs: []string{"tenant-2"}}); !errors.Is(err, ErrSelectorConflict) {
		t.Fatalf("expected tenant conflict, got %v", err)
	}
}

func TestSelectorTypedPredicates(t *testing.T) {
	if err := (Selector{Predicates: []Predicate{{Attribute: "x", Type: ValueString, Operator: Operator("unknown"), StringValue: "x"}}}).Validate(); !errors.Is(err, ErrSelectorInvalid) {
		t.Fatalf("expected operator rejection, got %v", err)
	}
	selector := Selector{Predicates: []Predicate{
		{Attribute: "region", Type: ValueString, Operator: OpEqual, StringValue: "cn"},
		{Attribute: "count", Type: ValueNumber, Operator: OpEqual, NumberValue: 2},
		{Attribute: "active", Type: ValueBool, Operator: OpEqual, BoolValue: true},
		{Attribute: "tags", Type: ValueStringSet, Operator: OpContainsAll, StringValues: []string{"a"}},
	}}
	matched, err := selector.Match(Resource{Kind: "item", ID: "1", Attributes: map[string]any{"region": "cn", "count": 2.0, "active": true, "tags": []any{"a", "b"}}})
	if err != nil || !matched {
		t.Fatalf("matched=%v err=%v", matched, err)
	}
	_, err = (Selector{Predicates: []Predicate{
		{Attribute: "region", Type: ValueString, Operator: OpEqual, StringValue: "cn"},
		{Attribute: "region", Type: ValueString, Operator: OpEqual, StringValue: "us"},
	}}).Normalize()
	if !errors.Is(err, ErrSelectorConflict) {
		t.Fatalf("expected predicate conflict, got %v", err)
	}
}
