package authn

import (
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/sdkerr"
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
	principal := result.SecurityContext.Principal
	methods := make([]string, 0, len(result.SecurityContext.Credential.Evidence))
	for _, evidence := range result.SecurityContext.Credential.Evidence {
		methods = append(methods, string(evidence.Method))
	}
	return audit.Event{
		SchemaVersion: audit.SchemaVersion,
		Category:      audit.CategoryAuthentication, Action: "authenticate", Outcome: outcome, Code: code,
		TenantID: request.TenantID, AppID: request.AppID,
		Subject:               audit.Identity{Type: string(principal.Type), ID: principal.ID, TenantID: principal.TenantID},
		CredentialID:          result.SecurityContext.Credential.CredentialID,
		SessionID:             result.SecurityContext.Credential.SessionID,
		DelegationID:          result.SecurityContext.Credential.DelegationID,
		AuthenticationMethods: methods,
		Assurance:             result.SecurityContext.EffectiveAssurance(),
		Reason:                reason, At: at,
	}
}
