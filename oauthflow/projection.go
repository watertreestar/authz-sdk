package oauthflow

import (
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
)

// SubjectAuthenticationFromSecurityContext projects trusted authentication
// evidence for authorization-code issuance. The earliest proof time is used
// conservatively so a fresh secondary factor cannot make an older primary
// authentication appear newer than it was.
func SubjectAuthenticationFromSecurityContext(security authn.SecurityContext) (SubjectAuthenticationEvidence, error) {
	security = security.Clone()
	if security.Principal.Type != authn.PrincipalUser || security.Principal.ID == "" || security.Principal.TenantID == "" || security.Principal.Actor != nil {
		return SubjectAuthenticationEvidence{}, ErrInvalid
	}
	methods := make([]string, 0, len(security.Credential.Evidence))
	var authenticatedAt time.Time
	for _, evidence := range security.Credential.Evidence {
		if evidence.Method == "" || evidence.AuthenticatedAt.IsZero() || evidence.Assurance <= 0 {
			return SubjectAuthenticationEvidence{}, ErrInvalid
		}
		methods = append(methods, string(evidence.Method))
		if authenticatedAt.IsZero() || evidence.AuthenticatedAt.Before(authenticatedAt) {
			authenticatedAt = evidence.AuthenticatedAt
		}
	}
	methods = uniqueSorted(methods)
	assurance := security.EffectiveAssurance()
	if len(methods) == 0 || assurance <= 0 {
		return SubjectAuthenticationEvidence{}, ErrInvalid
	}
	return SubjectAuthenticationEvidence{TenantID: security.Principal.TenantID, SubjectID: security.Principal.ID, AuthenticatedAt: authenticatedAt.UTC(), Methods: methods, Assurance: assurance}, nil
}

// M2MClient projects an active confidential client into the SDK's existing
// client-credentials model without exposing any credential material.
func M2MClient(client ClientDefinition) (core.Client, error) {
	if client.Type != ClientConfidential || client.Status != ClientActive || !containsGrant(client.GrantTypes, GrantClientCredentials) {
		return core.Client{}, ErrClientInvalid
	}
	return core.Client{ID: client.ID, Name: client.Name, TenantID: client.TenantID, Enabled: true, GrantedScopes: append([]string(nil), client.AllowedScopes...), AllowedAudiences: append([]string(nil), client.AllowedAudiences...), Attributes: map[string]string{"app_id": client.AppID}}, nil
}

// AccessTokenIdentity projects a validated authorization-code intent into the
// SDK's JOSE identity without dropping client, scope, audience or OIDC nonce.
func AccessTokenIdentity(intent TokenIssueIntent, appID string, expiresAt time.Time) (core.TokenIdentity, error) {
	methods := uniqueSorted(intent.AuthenticationMethods)
	if intent.TenantID == "" || intent.ClientID == "" || intent.SubjectID == "" || len(intent.Scopes) == 0 || len(intent.Audiences) == 0 || intent.AuthenticatedAt.IsZero() || !expiresAt.After(intent.AuthenticatedAt) || len(methods) == 0 || intent.AuthenticationAssurance <= 0 {
		return core.TokenIdentity{}, ErrInvalid
	}
	var binding loginstate.Binding
	if intent.LoginBinding != nil {
		binding = *intent.LoginBinding
		if binding.Validate() != nil || binding.TenantID != intent.TenantID || binding.SubjectID != intent.SubjectID || binding.AppID != appID || binding.ClientID != intent.ClientID {
			return core.TokenIdentity{}, ErrInvalid
		}
	}
	result := core.TokenIdentity{
		Subject: authn.Principal{Type: authn.PrincipalUser, ID: intent.SubjectID, TenantID: intent.TenantID},
		Scopes:  append([]string(nil), intent.Scopes...), Audience: append([]string(nil), intent.Audiences...),
		AppID: appID, ClientID: intent.ClientID, Nonce: intent.Nonce, ExpiresAt: expiresAt,
		AuthenticatedAt: intent.AuthenticatedAt, AuthenticationMethods: methods, AuthenticationAssurance: intent.AuthenticationAssurance,
	}
	if intent.LoginBinding != nil {
		result.Issuer = binding.Issuer
		result.CredentialProfile = loginstate.UserSessionProfile
		result.SessionID = binding.SessionID
		result.RefreshFamilyID = binding.FamilyID
		result.AuthenticationVersion = binding.AuthVersion
	}
	return result, nil
}
