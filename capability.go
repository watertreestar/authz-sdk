package authz

// Capability groups related permissions for administration and display.
// Authorization decisions should use permission codes, not capability codes.
type Capability struct {
	Code        string `json:"code"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Parent      string `json:"parent,omitempty"`
	Sort        int    `json:"sort,omitempty"`
}
