package keyring

import "github.com/watertreestar/authz-sdk/audit"

func (e Event) AuditEvent() audit.Event {
	return audit.Event{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryKey, Action: string(e.Type), Outcome: audit.OutcomeSuccess, Actor: audit.Identity{ID: e.Actor}, Resource: audit.Resource{Type: "signing_key", ID: e.KeyID}, StateVersion: e.StateVersion, At: e.At, Details: map[string]string{"issuer": e.Issuer, "algorithm": string(e.Algorithm)}}
}
