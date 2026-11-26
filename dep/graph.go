// Package dep provides deterministic dependency-graph algorithms for SDK domain models.
package dep

import (
	"fmt"
	"sort"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

var (
	ErrCycle   = sdkerr.New(sdkerr.CodeStateConflict, sdkerr.ClassFailedPrecondition, "dependency cycle")
	ErrSelfDep = sdkerr.New(sdkerr.CodeStateInvalid, sdkerr.ClassInvalidArgument, "self dependency")
)

// Graph is a directed acyclic graph whose edges mean "node requires dependency".
// Graph itself is not concurrency-safe; callers can protect it or build it per operation.
type Graph struct {
	requires   map[string]map[string]struct{}
	dependents map[string]map[string]struct{}
}

func New() *Graph {
	return &Graph{
		requires:   make(map[string]map[string]struct{}),
		dependents: make(map[string]map[string]struct{}),
	}
}

func (g *Graph) Clone() *Graph {
	out := New()
	for _, node := range g.Nodes() {
		_ = out.Add(node, g.Requires(node)...)
	}
	return out
}

func (g *Graph) Has(node string) bool {
	_, ok := g.requires[node]
	return ok
}

func (g *Graph) Nodes() []string { return mapKeys(g.requires) }

func (g *Graph) AddNode(node string) {
	if _, ok := g.requires[node]; !ok {
		g.requires[node] = make(map[string]struct{})
	}
	if _, ok := g.dependents[node]; !ok {
		g.dependents[node] = make(map[string]struct{})
	}
}

func (g *Graph) CanAdd(node string, requires []string) error {
	for _, dependency := range requires {
		if dependency == node {
			return fmt.Errorf("%w: %s", ErrSelfDep, node)
		}
		if g.Reachable(dependency, node) {
			return fmt.Errorf("%w: adding %s -> %s", ErrCycle, node, dependency)
		}
	}
	return nil
}

func (g *Graph) Add(node string, requires ...string) error {
	if err := g.CanAdd(node, requires); err != nil {
		return err
	}
	g.AddNode(node)
	for _, dependency := range requires {
		g.AddNode(dependency)
		if _, exists := g.requires[node][dependency]; exists {
			continue
		}
		g.requires[node][dependency] = struct{}{}
		g.dependents[dependency][node] = struct{}{}
	}
	return nil
}

func (g *Graph) Requires(node string) []string { return memberKeys(g.requires[node]) }

func (g *Graph) Dependents(node string) []string { return memberKeys(g.dependents[node]) }

func (g *Graph) Reachable(from, to string) bool {
	if from == to {
		return true
	}
	seen := map[string]bool{from: true}
	stack := []string{from}
	for len(stack) > 0 {
		node := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for dependency := range g.requires[node] {
			if dependency == to {
				return true
			}
			if !seen[dependency] {
				seen[dependency] = true
				stack = append(stack, dependency)
			}
		}
	}
	return false
}

// Closure returns nodes and all transitive dependencies in dependency-first order.
func (g *Graph) Closure(nodes ...string) []string {
	selected := make(map[string]bool, len(nodes))
	stack := append([]string(nil), nodes...)
	for _, node := range nodes {
		selected[node] = true
	}
	for len(stack) > 0 {
		node := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for dependency := range g.requires[node] {
			if !selected[dependency] {
				selected[dependency] = true
				stack = append(stack, dependency)
			}
		}
	}
	return g.topoSubset(selected)
}

// RevokePlan calculates a safe removal plan from an enabled node set.
func (g *Graph) RevokePlan(enabled, remove []string, force bool) (plan, conflicts []string) {
	removeSet := boolSet(remove)
	enabledSet := boolSet(enabled)
	for node := range removeSet {
		delete(enabledSet, node)
	}
	if !force {
		for _, node := range boolKeys(enabledSet) {
			for dependency := range g.requires[node] {
				if removeSet[dependency] {
					conflicts = append(conflicts, node)
					break
				}
			}
		}
		if len(conflicts) > 0 {
			return nil, conflicts
		}
		return g.topoSubset(removeSet), nil
	}
	for changed := true; changed; {
		changed = false
		for _, node := range boolKeys(enabledSet) {
			for dependency := range g.requires[node] {
				if removeSet[dependency] {
					removeSet[node] = true
					delete(enabledSet, node)
					changed = true
					break
				}
			}
		}
	}
	return g.topoSubset(removeSet), nil
}

func (g *Graph) TopoSort() ([]string, error) {
	indegree := make(map[string]int, len(g.requires))
	for node := range g.requires {
		indegree[node] = len(g.requires[node])
	}
	queue := make([]string, 0, len(indegree))
	for node, degree := range indegree {
		if degree == 0 {
			queue = append(queue, node)
		}
	}
	result := make([]string, 0, len(indegree))
	for len(queue) > 0 {
		sort.Strings(queue)
		node := queue[0]
		queue = queue[1:]
		result = append(result, node)
		for _, dependent := range g.Dependents(node) {
			indegree[dependent]--
			if indegree[dependent] == 0 {
				queue = append(queue, dependent)
			}
		}
	}
	if len(result) != len(indegree) {
		return nil, ErrCycle
	}
	return result, nil
}

func (g *Graph) topoSubset(selected map[string]bool) []string {
	visited := make(map[string]bool, len(selected))
	result := make([]string, 0, len(selected))
	var visit func(string)
	visit = func(node string) {
		if visited[node] {
			return
		}
		visited[node] = true
		for _, dependency := range g.Requires(node) {
			if selected[dependency] {
				visit(dependency)
			}
		}
		result = append(result, node)
	}
	for _, node := range boolKeys(selected) {
		visit(node)
	}
	return result
}

func boolSet(values []string) map[string]bool {
	out := make(map[string]bool, len(values))
	for _, value := range values {
		if value != "" {
			out[value] = true
		}
	}
	return out
}

func boolKeys(values map[string]bool) []string {
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func memberKeys(values map[string]struct{}) []string {
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func mapKeys[T any](values map[string]T) []string {
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}
