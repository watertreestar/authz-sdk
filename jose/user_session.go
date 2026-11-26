package jose

import (
	root "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
)

// RequiresUserSession reports server-enforced strict mode, not a token claim.
func (v *Verifier) RequiresUserSession() bool { return v != nil && v.config.RequireUserSession }

func userAccess(i root.TokenIdentity) loginstate.Access {
	return loginstate.Access{Profile: i.CredentialProfile, Binding: loginstate.Binding{SchemaVersion: loginstate.SchemaVersion, Issuer: i.Issuer, TenantID: i.Subject.TenantID, SubjectType: string(i.Subject.Type), SubjectID: i.Subject.ID, AppID: i.AppID, ClientID: i.ClientID, SessionID: i.SessionID, FamilyID: i.RefreshFamilyID, AuthVersion: i.AuthenticationVersion}, TokenID: i.TokenID, IssuedAt: i.IssuedAt, NotBefore: i.NotBefore, ExpiresAt: i.ExpiresAt, Scopes: i.Scopes, Audience: i.Audience, AuthenticatedAt: i.AuthenticatedAt, Methods: i.AuthenticationMethods, Assurance: i.AuthenticationAssurance}
}

func validateUserProfile(i root.TokenIdentity, required bool) error {
	present := i.CredentialProfile != "" || i.SessionID != "" || i.RefreshFamilyID != ""
	if !required && !present {
		return nil
	}
	if i.CredentialProfile != loginstate.UserSessionProfile || i.Subject.Type != authn.PrincipalUser || i.Subject.Actor != nil || i.DelegationID != "" || i.AppGrantID != "" || userAccess(i).Binding.Validate() != nil {
		return ErrInvalidClaims
	}
	return nil
}
