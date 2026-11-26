package identity

import (
	"context"
	"fmt"

	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/credential"
)

type SnapshotPasswordResolver struct {
	Identities  State
	Credentials credential.State
	Normalizer  IdentifierNormalizer
}

func (r SnapshotPasswordResolver) ResolvePasswordIdentity(_ context.Context, tenantID, appID, provider, identifier string) (authn.PasswordIdentity, error) {
	binding, found := r.Identities.BindingWithNormalizer(tenantID, appID, provider, identifier, r.Normalizer)
	if !found {
		return authn.PasswordIdentity{}, ErrBindingNotFound
	}
	if binding.Status != BindingActive {
		return authn.PasswordIdentity{}, ErrDisabled
	}
	account, found := r.Identities.Account(tenantID, binding.AccountID)
	if !found {
		return authn.PasswordIdentity{}, ErrAccountNotFound
	}
	if account.Status != AccountActive {
		return authn.PasswordIdentity{}, ErrDisabled
	}
	record, found := r.Credentials.Find(binding.CredentialID)
	if !found {
		return authn.PasswordIdentity{}, fmt.Errorf("%w: password credential", credential.ErrCredentialMissing)
	}
	attributes := make(map[string]any, len(account.Attributes))
	for key, value := range account.Attributes {
		attributes[key] = value
	}
	return authn.PasswordIdentity{
		Principal:  authn.Principal{Type: authn.PrincipalUser, ID: account.ID, TenantID: account.TenantID, Attributes: attributes},
		Credential: record, AppID: binding.AppID, AuthVersion: account.AuthVersion,
	}, nil
}
