package authz

// Module is a tenant-entitlement unit composed of features.
type Module struct {
	Code        string   `json:"code"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	DependsOn   []string `json:"depends_on,omitempty"`
}

// Feature is the smallest product function that can be granted to a role.
// Permissions reference codes registered in Registry.
type Feature struct {
	Code        string   `json:"code"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Module      string   `json:"module,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
	DependsOn   []string `json:"depends_on,omitempty"`
}
