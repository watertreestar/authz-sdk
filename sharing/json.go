package sharing

import (
	"encoding/json"

	"github.com/watertreestar/authz-sdk/embedded"
)

// Keep the same resource JSON wire format as the restricted embed protocol.
func (c Capability) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(embedded.Capability{Permission: c.Permission, Resource: c.Resource})
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(b, &fields); err != nil {
		return nil, err
	}
	fields["operation"], err = json.Marshal(c.Operation)
	if err != nil {
		return nil, err
	}
	return json.Marshal(fields)
}
func (c *Capability) UnmarshalJSON(b []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return err
	}
	var operation Operation
	if err := json.Unmarshal(fields["operation"], &operation); err != nil {
		return err
	}
	delete(fields, "operation")
	remaining, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	var value embedded.Capability
	if err = json.Unmarshal(remaining, &value); err != nil {
		return err
	}
	*c = Capability{Permission: value.Permission, Resource: value.Resource, Operation: operation}
	return nil
}
