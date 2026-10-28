package oauthflow

import (
	core "authz-sdk"
)

// M2MClient projects an active confidential client into the SDK's existing
// client-credentials model without exposing any credential material.
func M2MClient(client ClientDefinition) (core.Client, error) {
	if client.Type != ClientConfidential || client.Status != ClientActive || !containsGrant(client.GrantTypes, GrantClientCredentials) {
		return core.Client{}, ErrClientInvalid
	}
	return core.Client{ID: client.ID, Name: client.Name, TenantID: client.TenantID, Enabled: true, GrantedScopes: append([]string(nil), client.AllowedScopes...), AllowedAudiences: append([]string(nil), client.AllowedAudiences...), Attributes: map[string]string{"app_id": client.AppID}}, nil
}
