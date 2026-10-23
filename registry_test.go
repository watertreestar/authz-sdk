package authz

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

func TestRegistryExpandAndMetadata(t *testing.T) {
	r := NewRegistry()
	must(t, r.RegisterCapability(Capability{Code: "order.manage", Name: "Order management"}))
	must(t, r.RegisterPermission(Permission{Code: "order:read", Name: "Read orders", Capability: "order.manage"}))
	must(t, r.RegisterPermission(Permission{
		Code: "order:cancel", Name: "Cancel orders", Capability: "order.manage",
		DependsOn: []string{"order:read"},
	}))
	must(t, r.RegisterAPI(API{Method: "post", Path: "/orders/:id/cancel", Permission: "order:cancel"}))

	got, err := r.Expand("order:cancel")
	must(t, err)
	want := []string{"order:cancel", "order:read"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Expand() = %v, want %v", got, want)
	}
	metadata := r.Metadata()
	if metadata.APIs[0].Method != "POST" {
		t.Fatalf("method = %q, want POST", metadata.APIs[0].Method)
	}
}

func TestRegistryValidation(t *testing.T) {
	r := NewRegistry()
	must(t, r.RegisterCapability(Capability{Code: "order.manage", Name: "Order management"}))
	if err := r.RegisterPermission(Permission{
		Code: "order:create", Name: "Create", Capability: "order.manage", DependsOn: []string{"order:read"},
	}); !errors.Is(err, ErrUnknownPermission) {
		t.Fatalf("error = %v, want ErrUnknownPermission", err)
	}
	must(t, r.RegisterPermission(Permission{Code: "order:read", Name: "Read", Capability: "order.manage"}))
	if err := r.RegisterPermission(Permission{Code: "order:read", Name: "Read", Capability: "order.manage"}); !errors.Is(err, ErrDuplicatePermission) {
		t.Fatalf("error = %v, want ErrDuplicatePermission", err)
	}
	if err := r.RegisterPermission(Permission{
		Code: "order:self", Name: "Self", Capability: "order.manage", DependsOn: []string{"order:self"},
	}); !errors.Is(err, ErrDependencyCycle) {
		t.Fatalf("error = %v, want ErrDependencyCycle", err)
	}
}

func TestRegistryModulesAndFeatures(t *testing.T) {
	r := NewRegistry()
	must(t, r.RegisterCapability(Capability{Code: "report", Name: "Reports"}))
	must(t, r.RegisterPermission(Permission{Code: "report:read", Name: "Read", Capability: "report"}))
	must(t, r.RegisterPermission(Permission{Code: "report:export", Name: "Export", Capability: "report", DependsOn: []string{"report:read"}}))
	must(t, r.RegisterModule(Module{Code: "base", Name: "Base"}))
	must(t, r.RegisterModule(Module{Code: "reporting", Name: "Reporting", DependsOn: []string{"base"}}))
	must(t, r.RegisterFeature(Feature{Code: "report.view", Name: "View", Module: "base", Permissions: []string{"report:read"}}))
	must(t, r.RegisterFeature(Feature{Code: "report.export", Name: "Export", Module: "reporting", Permissions: []string{"report:export"}, DependsOn: []string{"report.view"}}))

	if got, want := mustValue(r.ExpandModules("reporting")), []string{"base", "reporting"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("ExpandModules() = %v, want %v", got, want)
	}
	if got, want := mustValue(r.ExpandFeatures("report.export")), []string{"report.view", "report.export"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("ExpandFeatures() = %v, want %v", got, want)
	}
	if got, want := mustValue(r.FeaturePermissions("report.export")), []string{"report:export", "report:read"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("FeaturePermissions() = %v, want %v", got, want)
	}
	metadata := r.Metadata()
	if len(metadata.Modules) != 2 || len(metadata.Features) != 2 {
		t.Fatalf("metadata = %#v", metadata)
	}
	metadata.Features[0].Permissions[0] = "changed"
	feature, _ := r.Feature("report.view")
	if feature.Permissions[0] != "report:read" {
		t.Fatal("metadata mutation changed registry")
	}
	module, ok := r.Module("reporting")
	if !ok || module.Code != "reporting" {
		t.Fatalf("Module() = %#v, %v", module, ok)
	}
	permission, ok := r.Permission("report:read")
	if !ok || permission.Code != "report:read" {
		t.Fatalf("Permission() = %#v, %v", permission, ok)
	}
	plan, conflicts, err := r.PlanModuleRevocation([]string{"base", "reporting"}, []string{"base"}, false)
	if err != nil || plan != nil || !reflect.DeepEqual(conflicts, []string{"reporting"}) {
		t.Fatalf("PlanModuleRevocation() = %v, %v, %v", plan, conflicts, err)
	}
	plan, conflicts, err = r.PlanFeatureRevocation([]string{"report.view", "report.export"}, []string{"report.view"}, true)
	if err != nil || len(conflicts) != 0 || !reflect.DeepEqual(plan, []string{"report.view", "report.export"}) {
		t.Fatalf("PlanFeatureRevocation() = %v, %v, %v", plan, conflicts, err)
	}
	encoded, err := json.Marshal(r)
	if err != nil || len(encoded) == 0 {
		t.Fatalf("MarshalJSON() = %q, %v", encoded, err)
	}
}

func mustValue[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
