package credential

import "github.com/watertreestar/authz-sdk/audit"

func (e Event) AuditEvent() audit.Event {
	return audit.Event{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryCredential, Action: string(e.Type), Outcome: audit.OutcomeSuccess, TenantID: e.Subject.TenantID, Actor: audit.Identity{ID: e.Actor, TenantID: e.Subject.TenantID}, Subject: audit.Identity{Type: string(e.Subject.Type), ID: e.Subject.ID, TenantID: e.Subject.TenantID}, CredentialID: e.CredentialID, StateVersion: e.StateVersion, At: e.At}
}
