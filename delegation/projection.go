package delegation

import (
	core "authz-sdk"
	"authz-sdk/appreg"
)

// FromApplicationDelegation projects the legacy appreg model into the richer grant model.
// The caller supplies actor and subject because the legacy model only stores their IDs indirectly.
func FromApplicationDelegation(value appreg.Delegation, actor, subject core.Subject) Grant {
	return Grant{ID: value.ID, TenantID: value.TenantID, AppID: value.AppID, Mode: ModeRestricted, Actor: actor, Subject: subject, Scopes: append([]string(nil), value.Scopes...), Audiences: []string{value.Audience}, ExpiresAt: value.ExpiresAt, Approval: Approval{Required: value.ApprovedBy != "", ApprovedBy: value.ApprovedBy}, Status: StatusActive}
}
