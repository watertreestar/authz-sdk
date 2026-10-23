package authz

// Permission is the smallest capability used for authorization decisions.
type Permission struct {
	Code        string   `json:"code"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Capability  string   `json:"capability"`
	DependsOn   []string `json:"depends_on,omitempty"`
}

// API describes an HTTP endpoint protected by a permission.
type API struct {
	Method     string `json:"method"`
	Path       string `json:"path"`
	Permission string `json:"permission"`
}
