package tenant

import "github.com/watertreestar/authz-sdk/audit"

func (e Event) AuditEvent() audit.Event {
	return audit.Event{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryTenant, Action: e.Type, Outcome: audit.OutcomeSuccess, TenantID: e.TenantID, Actor: audit.Identity{ID: e.ActorID, TenantID: e.TenantID}, Resource: audit.Resource{Type: e.AggregateType, ID: e.AggregateID, TenantID: e.TenantID}, At: e.At}
}
