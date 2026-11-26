package accountsystem

import (
	"fmt"
	"sort"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

// Registry is an immutable set of account systems. Unknown names never create
// a system or fall back to a default; duplicate registrations are rejected.
type Registry struct{ systems map[string]*System }

func NewRegistry(systems ...*System) (*Registry, error) {
	if len(systems) == 0 {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	r := &Registry{systems: make(map[string]*System, len(systems))}
	for _, system := range systems {
		if system == nil || system.manager == nil || !validName(system.name) {
			return nil, sdkerr.ErrInvalidConfiguration
		}
		if _, exists := r.systems[system.name]; exists {
			return nil, fmt.Errorf("%w: duplicate account system %q", sdkerr.ErrInvalidConfiguration, system.name)
		}
		r.systems[system.name] = system
	}
	return r, nil
}

func (r *Registry) Get(name string) (*System, error) {
	if r == nil {
		return nil, ErrNotFound
	}
	system, exists := r.systems[name]
	if !exists {
		return nil, ErrNotFound
	}
	return system, nil
}

func (r *Registry) Names() []string {
	if r == nil {
		return nil
	}
	names := make([]string, 0, len(r.systems))
	for name := range r.systems {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
