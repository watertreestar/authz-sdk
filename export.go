package authz

import (
	"encoding/json"
	"sort"
)

type Metadata struct {
	Capabilities []Capability `json:"capabilities"`
	Permissions  []Permission `json:"permissions"`
	APIs         []API        `json:"apis"`
	Modules      []Module     `json:"modules,omitempty"`
	Features     []Feature    `json:"features,omitempty"`
}

func (r *Registry) Metadata() Metadata {
	r.mu.RLock()
	defer r.mu.RUnlock()
	m := Metadata{
		Capabilities: make([]Capability, 0, len(r.capabilities)),
		Permissions:  make([]Permission, 0, len(r.permissions)),
		APIs:         make([]API, 0, len(r.apis)),
		Modules:      make([]Module, 0, len(r.modules)),
		Features:     make([]Feature, 0, len(r.features)),
	}
	for _, item := range r.capabilities {
		m.Capabilities = append(m.Capabilities, item)
	}
	for _, item := range r.permissions {
		m.Permissions = append(m.Permissions, item)
	}
	for _, item := range r.apis {
		m.APIs = append(m.APIs, item)
	}
	for _, item := range r.modules {
		m.Modules = append(m.Modules, cloneModule(item))
	}
	for _, item := range r.features {
		m.Features = append(m.Features, cloneFeature(item))
	}
	sort.Slice(m.Capabilities, func(i, j int) bool { return m.Capabilities[i].Code < m.Capabilities[j].Code })
	sort.Slice(m.Permissions, func(i, j int) bool { return m.Permissions[i].Code < m.Permissions[j].Code })
	sort.Slice(m.APIs, func(i, j int) bool {
		if m.APIs[i].Path == m.APIs[j].Path {
			return m.APIs[i].Method < m.APIs[j].Method
		}
		return m.APIs[i].Path < m.APIs[j].Path
	})
	sort.Slice(m.Modules, func(i, j int) bool { return m.Modules[i].Code < m.Modules[j].Code })
	sort.Slice(m.Features, func(i, j int) bool { return m.Features[i].Code < m.Features[j].Code })
	return m
}

func (r *Registry) MarshalJSON() ([]byte, error) {
	return json.Marshal(r.Metadata())
}
