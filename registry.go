package authz

import (
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/watertreestar/authz-sdk/dep"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

var (
	ErrDuplicateCapability = sdkerr.New(sdkerr.CodeStateConflict, sdkerr.ClassConflict, "duplicate capability")
	ErrDuplicatePermission = sdkerr.New(sdkerr.CodeStateConflict, sdkerr.ClassConflict, "duplicate permission")
	ErrDuplicateAPI        = sdkerr.New(sdkerr.CodeStateConflict, sdkerr.ClassConflict, "duplicate api")
	ErrUnknownCapability   = sdkerr.New(sdkerr.CodeStateNotFound, sdkerr.ClassNotFound, "unknown capability")
	ErrUnknownPermission   = sdkerr.New(sdkerr.CodeStateNotFound, sdkerr.ClassNotFound, "unknown permission")
	ErrDependencyCycle     = sdkerr.New(sdkerr.CodeStateConflict, sdkerr.ClassFailedPrecondition, "permission dependency cycle")
	ErrDuplicateModule     = sdkerr.New(sdkerr.CodeStateConflict, sdkerr.ClassConflict, "duplicate module")
	ErrDuplicateFeature    = sdkerr.New(sdkerr.CodeStateConflict, sdkerr.ClassConflict, "duplicate feature")
	ErrUnknownModule       = sdkerr.New(sdkerr.CodeStateNotFound, sdkerr.ClassNotFound, "unknown module")
	ErrUnknownFeature      = sdkerr.New(sdkerr.CodeStateNotFound, sdkerr.ClassNotFound, "unknown feature")
)

// Registry stores permission metadata declared by a service.
// Registration is safe for concurrent use.
type Registry struct {
	mu           sync.RWMutex
	capabilities map[string]Capability
	permissions  map[string]Permission
	apis         map[string]API
	modules      map[string]Module
	features     map[string]Feature
	moduleGraph  *dep.Graph
	featureGraph *dep.Graph
}

func NewRegistry() *Registry {
	return &Registry{
		capabilities: make(map[string]Capability),
		permissions:  make(map[string]Permission),
		apis:         make(map[string]API),
		modules:      make(map[string]Module),
		features:     make(map[string]Feature),
		moduleGraph:  dep.New(),
		featureGraph: dep.New(),
	}
}

func (r *Registry) RegisterModule(module Module) error {
	module.Code = strings.TrimSpace(module.Code)
	module.Name = strings.TrimSpace(module.Name)
	module.DependsOn = uniqueStrings(module.DependsOn)
	if module.Code == "" || module.Name == "" {
		return sdkerr.ErrInvalidArgument
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.modules[module.Code]; exists {
		return fmt.Errorf("%w: %s", ErrDuplicateModule, module.Code)
	}
	for _, dependency := range module.DependsOn {
		if _, exists := r.modules[dependency]; !exists {
			return fmt.Errorf("%w: dependency %s", ErrUnknownModule, dependency)
		}
	}
	if err := r.moduleGraph.Add(module.Code, module.DependsOn...); err != nil {
		return fmt.Errorf("%w: %v", ErrDependencyCycle, err)
	}
	r.modules[module.Code] = cloneModule(module)
	return nil
}

func (r *Registry) RegisterFeature(feature Feature) error {
	feature.Code = strings.TrimSpace(feature.Code)
	feature.Name = strings.TrimSpace(feature.Name)
	feature.Module = strings.TrimSpace(feature.Module)
	feature.Permissions = uniqueStrings(feature.Permissions)
	feature.DependsOn = uniqueStrings(feature.DependsOn)
	if feature.Code == "" || feature.Name == "" || len(feature.Permissions) == 0 {
		return sdkerr.ErrInvalidArgument
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.features[feature.Code]; exists {
		return fmt.Errorf("%w: %s", ErrDuplicateFeature, feature.Code)
	}
	if feature.Module != "" {
		if _, exists := r.modules[feature.Module]; !exists {
			return fmt.Errorf("%w: %s", ErrUnknownModule, feature.Module)
		}
	}
	for _, permission := range feature.Permissions {
		if _, exists := r.permissions[permission]; !exists {
			return fmt.Errorf("%w: %s", ErrUnknownPermission, permission)
		}
	}
	for _, dependency := range feature.DependsOn {
		if _, exists := r.features[dependency]; !exists {
			return fmt.Errorf("%w: dependency %s", ErrUnknownFeature, dependency)
		}
	}
	if err := r.featureGraph.Add(feature.Code, feature.DependsOn...); err != nil {
		return fmt.Errorf("%w: %v", ErrDependencyCycle, err)
	}
	r.features[feature.Code] = cloneFeature(feature)
	return nil
}

func (r *Registry) Module(code string) (Module, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	module, ok := r.modules[code]
	return cloneModule(module), ok
}

func (r *Registry) Feature(code string) (Feature, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	feature, ok := r.features[code]
	return cloneFeature(feature), ok
}

func (r *Registry) Permission(code string) (Permission, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	permission, ok := r.permissions[code]
	permission.DependsOn = append([]string(nil), permission.DependsOn...)
	return permission, ok
}

func (r *Registry) ExpandModules(codes ...string) ([]string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, code := range codes {
		if _, exists := r.modules[code]; !exists {
			return nil, fmt.Errorf("%w: %s", ErrUnknownModule, code)
		}
	}
	return r.moduleGraph.Closure(codes...), nil
}

func (r *Registry) ExpandFeatures(codes ...string) ([]string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, code := range codes {
		if _, exists := r.features[code]; !exists {
			return nil, fmt.Errorf("%w: %s", ErrUnknownFeature, code)
		}
	}
	return r.featureGraph.Closure(codes...), nil
}

func (r *Registry) FeaturePermissions(codes ...string) ([]string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, code := range codes {
		if _, exists := r.features[code]; !exists {
			return nil, fmt.Errorf("%w: %s", ErrUnknownFeature, code)
		}
	}
	permissions := make(map[string]struct{})
	for _, code := range r.featureGraph.Closure(codes...) {
		for _, permission := range r.features[code].Permissions {
			permissions[permission] = struct{}{}
		}
	}
	out := make([]string, 0, len(permissions))
	for permission := range permissions {
		out = append(out, permission)
	}
	sort.Strings(out)
	return out, nil
}

func (r *Registry) PlanModuleRevocation(enabled, remove []string, force bool) (plan, conflicts []string, err error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, code := range append(append([]string(nil), enabled...), remove...) {
		if _, exists := r.modules[code]; !exists {
			return nil, nil, fmt.Errorf("%w: %s", ErrUnknownModule, code)
		}
	}
	plan, conflicts = r.moduleGraph.RevokePlan(enabled, remove, force)
	return plan, conflicts, nil
}

func (r *Registry) PlanFeatureRevocation(enabled, remove []string, force bool) (plan, conflicts []string, err error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, code := range append(append([]string(nil), enabled...), remove...) {
		if _, exists := r.features[code]; !exists {
			return nil, nil, fmt.Errorf("%w: %s", ErrUnknownFeature, code)
		}
	}
	plan, conflicts = r.featureGraph.RevokePlan(enabled, remove, force)
	return plan, conflicts, nil
}

func (r *Registry) RegisterCapability(c Capability) error {
	c.Code = strings.TrimSpace(c.Code)
	c.Name = strings.TrimSpace(c.Name)
	if c.Code == "" || c.Name == "" {
		return sdkerr.ErrInvalidArgument
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.capabilities[c.Code]; exists {
		return fmt.Errorf("%w: %s", ErrDuplicateCapability, c.Code)
	}
	if c.Parent != "" {
		if _, exists := r.capabilities[c.Parent]; !exists {
			return fmt.Errorf("%w: parent %s", ErrUnknownCapability, c.Parent)
		}
	}
	r.capabilities[c.Code] = c
	return nil
}

func (r *Registry) RegisterPermission(p Permission) error {
	p.Code = strings.TrimSpace(p.Code)
	p.Name = strings.TrimSpace(p.Name)
	p.Capability = strings.TrimSpace(p.Capability)
	if p.Code == "" || p.Name == "" || p.Capability == "" {
		return sdkerr.ErrInvalidArgument
	}
	p.DependsOn = uniqueStrings(p.DependsOn)

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.permissions[p.Code]; exists {
		return fmt.Errorf("%w: %s", ErrDuplicatePermission, p.Code)
	}
	if _, exists := r.capabilities[p.Capability]; !exists {
		return fmt.Errorf("%w: %s", ErrUnknownCapability, p.Capability)
	}
	for _, dependency := range p.DependsOn {
		if dependency == p.Code {
			return fmt.Errorf("%w: %s depends on itself", ErrDependencyCycle, p.Code)
		}
		if _, exists := r.permissions[dependency]; !exists {
			return fmt.Errorf("%w: dependency %s", ErrUnknownPermission, dependency)
		}
	}
	r.permissions[p.Code] = p
	if cycle := findCycle(r.permissions); len(cycle) > 0 {
		delete(r.permissions, p.Code)
		return fmt.Errorf("%w: %s", ErrDependencyCycle, strings.Join(cycle, " -> "))
	}
	return nil
}

func (r *Registry) RegisterAPI(api API) error {
	api.Method = strings.ToUpper(strings.TrimSpace(api.Method))
	api.Path = strings.TrimSpace(api.Path)
	api.Permission = strings.TrimSpace(api.Permission)
	if api.Method == "" || api.Path == "" || api.Permission == "" {
		return sdkerr.ErrInvalidArgument
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.permissions[api.Permission]; !exists {
		return fmt.Errorf("%w: %s", ErrUnknownPermission, api.Permission)
	}
	key := api.Method + " " + api.Path
	if _, exists := r.apis[key]; exists {
		return fmt.Errorf("%w: %s", ErrDuplicateAPI, key)
	}
	r.apis[key] = api
	return nil
}

// UnregisterAPI removes exactly the matching API metadata entry. It is used by
// transport adapters to roll back a route registration that failed after the
// metadata reservation was made.
func (r *Registry) UnregisterAPI(api API) bool {
	api.Method = strings.ToUpper(strings.TrimSpace(api.Method))
	api.Path = strings.TrimSpace(api.Path)
	api.Permission = strings.TrimSpace(api.Permission)
	key := api.Method + " " + api.Path
	r.mu.Lock()
	defer r.mu.Unlock()
	current, exists := r.apis[key]
	if !exists || current.Permission != api.Permission {
		return false
	}
	delete(r.apis, key)
	return true
}

// Expand returns the supplied permissions and all transitive dependencies.
func (r *Registry) Expand(codes ...string) ([]string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := make(map[string]struct{})
	var visit func(string) error
	visit = func(code string) error {
		if _, seen := result[code]; seen {
			return nil
		}
		p, exists := r.permissions[code]
		if !exists {
			return fmt.Errorf("%w: %s", ErrUnknownPermission, code)
		}
		result[code] = struct{}{}
		for _, dependency := range p.DependsOn {
			if err := visit(dependency); err != nil {
				return err
			}
		}
		return nil
	}
	for _, code := range codes {
		if err := visit(code); err != nil {
			return nil, err
		}
	}
	out := make([]string, 0, len(result))
	for code := range result {
		out = append(out, code)
	}
	sort.Strings(out)
	return out, nil
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func findCycle(permissions map[string]Permission) []string {
	const (
		unvisited = iota
		visiting
		visited
	)
	state := make(map[string]int, len(permissions))
	stack := make([]string, 0, len(permissions))
	var dfs func(string) []string
	dfs = func(code string) []string {
		state[code] = visiting
		stack = append(stack, code)
		for _, dependency := range permissions[code].DependsOn {
			if state[dependency] == visiting {
				for i, item := range stack {
					if item == dependency {
						return append(append([]string{}, stack[i:]...), dependency)
					}
				}
			}
			if state[dependency] == unvisited {
				if cycle := dfs(dependency); len(cycle) > 0 {
					return cycle
				}
			}
		}
		stack = stack[:len(stack)-1]
		state[code] = visited
		return nil
	}
	for code := range permissions {
		if state[code] == unvisited {
			if cycle := dfs(code); len(cycle) > 0 {
				return cycle
			}
		}
	}
	return nil
}

func cloneModule(module Module) Module {
	module.DependsOn = append([]string(nil), module.DependsOn...)
	return module
}

func cloneFeature(feature Feature) Feature {
	feature.Permissions = append([]string(nil), feature.Permissions...)
	feature.DependsOn = append([]string(nil), feature.DependsOn...)
	return feature
}
