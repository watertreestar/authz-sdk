package dep

import (
	"errors"
	"reflect"
	"testing"
)

func TestClosureAndRevocation(t *testing.T) {
	graph := New()
	must(t, graph.Add("view"))
	must(t, graph.Add("export", "view"))
	must(t, graph.Add("schedule", "export"))
	if got, want := graph.Closure("schedule"), []string{"view", "export", "schedule"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Closure() = %v, want %v", got, want)
	}
	plan, conflicts := graph.RevokePlan([]string{"view", "export", "schedule"}, []string{"view"}, false)
	if plan != nil || !reflect.DeepEqual(conflicts, []string{"export"}) {
		t.Fatalf("RevokePlan() = %v, %v", plan, conflicts)
	}
	plan, conflicts = graph.RevokePlan([]string{"view", "export", "schedule"}, []string{"view"}, true)
	if len(conflicts) != 0 || !reflect.DeepEqual(plan, []string{"view", "export", "schedule"}) {
		t.Fatalf("forced RevokePlan() = %v, %v", plan, conflicts)
	}
}

func TestCycleDetectionAndCloneIsolation(t *testing.T) {
	graph := New()
	must(t, graph.Add("a"))
	must(t, graph.Add("b", "a"))
	if err := graph.Add("a", "b"); !errors.Is(err, ErrCycle) {
		t.Fatalf("error = %v, want ErrCycle", err)
	}
	clone := graph.Clone()
	must(t, clone.Add("c", "b"))
	if graph.Has("c") {
		t.Fatal("mutating clone changed original graph")
	}
	if got := graph.Dependents("a"); !reflect.DeepEqual(got, []string{"b"}) {
		t.Fatalf("Dependents() = %v", got)
	}
	if got, err := graph.TopoSort(); err != nil || !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("TopoSort() = %v, %v", got, err)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
