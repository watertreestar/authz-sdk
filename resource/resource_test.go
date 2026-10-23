package resource

import (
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
