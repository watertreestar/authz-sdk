package appreg

import "github.com/watertreestar/authz-sdk/audit"

func (e Event) AuditEvent() audit.Event {
	return audit.Event{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryApplication, Action: e.Type, Outcome: audit.OutcomeSuccess, TenantID: e.TenantID, Actor: audit.Identity{ID: e.ActorID, TenantID: e.TenantID}, Resource: audit.Resource{Type: "application", ID: e.AggregateID, TenantID: e.TenantID}, At: e.At}
}
