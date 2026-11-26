package refresh

import "github.com/watertreestar/authz-sdk/audit"

func (e Event) AuditEvent() audit.Event {
	outcome := audit.OutcomeSuccess
	if e.Type == EventReuseDetected {
		outcome = audit.OutcomeDenied
	}
	return audit.Event{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryCredential, Action: string(e.Type), Outcome: outcome, TenantID: e.Subject.TenantID, Actor: audit.Identity{ID: e.Actor, TenantID: e.Subject.TenantID}, Subject: audit.Identity{Type: string(e.Subject.Type), ID: e.Subject.ID, TenantID: e.Subject.TenantID}, CredentialID: e.TokenID, Resource: audit.Resource{Type: "refresh_family", ID: e.FamilyID, TenantID: e.Subject.TenantID}, StateVersion: e.StateVersion, At: e.At}
}
