package embedded

import (
	"bytes"
	"encoding/json"

	"github.com/watertreestar/authz-sdk/resource"
)

// This private wire projection keeps the public protocol in snake_case while
// all SDK authorization still uses the single canonical resource.Resource.
type resourceJSON struct {
	Scheme    string `json:"scheme,omitempty"`
	TenantID  string `json:"tenant_id"`
	AppID     string `json:"app_id"`
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	ProjectID string `json:"project_id,omitempty"`
	Name      string `json:"name,omitempty"`
	ID        string `json:"id"`
}
type capabilityJSON struct {
	Permission string       `json:"permission"`
	Resource   resourceJSON `json:"resource"`
}

func (c Capability) MarshalJSON() ([]byte, error) {
	r := c.Resource
	if r.Attributes != nil {
		return nil, ErrInvalid
	}
	return json.Marshal(capabilityJSON{c.Permission, resourceJSON{r.Scheme, r.TenantID, r.AppID, r.Kind, r.Namespace, r.ProjectID, r.Name, r.ID}})
}
func (c *Capability) UnmarshalJSON(b []byte) error {
	var v capabilityJSON
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&v); err != nil {
		return err
	}
	r := v.Resource
	*c = Capability{Permission: v.Permission, Resource: resource.Resource{Scheme: r.Scheme, TenantID: r.TenantID, AppID: r.AppID, Kind: r.Kind, Namespace: r.Namespace, ProjectID: r.ProjectID, Name: r.Name, ID: r.ID}}
	return nil
}
