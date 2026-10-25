package authn

import (
	"time"

	"authz-sdk/audit"
	"authz-sdk/sdkerr"
)

func authenticationAudit(request AuthRequest, result AuthResult, at time.Time) audit.Event {
	outcome := audit.OutcomeDenied
	code := sdkerr.CodeOf(result.Err)
	reason := "authentication rejected"
	if result.Status == AuthAuthenticated {
		outcome = audit.OutcomeSuccess
		code = ""
		reason = "authentication succeeded"
	} else if result.Status == AuthNotApplicable {
		outcome = audit.OutcomeFailure
		reason = "authentication not applicable"
	}
	principal := result.Principal
	if principal.ID == "" {
		principal = result.SecurityContext.Principal
	}
	return audit.Event{
		Category: audit.CategoryAuthentication, Action: "authenticate", Outcome: outcome, Code: code,
		TenantID: request.TenantID, AppID: request.AppID,
		Subject:      audit.Identity{Type: string(principal.Type), ID: principal.ID, TenantID: principal.TenantID},
		CredentialID: result.SecurityContext.Credential.CredentialID,
		SessionID:    result.SecurityContext.Credential.SessionID,
		DelegationID: result.SecurityContext.Credential.DelegationID,
		Reason:       reason, At: at,
	}
}
