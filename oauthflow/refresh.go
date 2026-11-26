package oauthflow

import (
	"context"
	"strings"

	"github.com/watertreestar/authz-sdk/credential/refresh"
)

// ExchangeRefreshToken rotates a client-bound refresh family and returns a
// narrowed access-token intent for a public client. Confidential clients must
// use ExchangeRefreshTokenWithVerifier. The host must atomically persist State.
func (m *Machine) ExchangeRefreshToken(ctx context.Context, oauthState State, refreshMachine *refresh.Machine, refreshState refresh.State, request RefreshExchangeRequest) (refresh.State, RefreshExchangeResult, []refresh.Event, error) {
	return m.exchangeRefreshToken(ctx, oauthState, refreshMachine, refreshState, request, nil)
}

// ExchangeRefreshTokenWithVerifier authenticates a confidential client before
// rotating its client-bound refresh family.
func (m *Machine) ExchangeRefreshTokenWithVerifier(ctx context.Context, oauthState State, refreshMachine *refresh.Machine, refreshState refresh.State, request RefreshExchangeRequest, input ClientAuthenticationInput, verifier ClientAuthenticationVerifier) (refresh.State, RefreshExchangeResult, []refresh.Event, error) {
	request.TenantID, request.ClientID = trim(request.TenantID), trim(request.ClientID)
	i := clientIndex(oauthState, request.ClientID)
	if i < 0 || verifier == nil {
		return refreshState, RefreshExchangeResult{}, nil, ErrClientInvalid
	}
	client := oauthState.Clients[i]
	if client.Type != ClientConfidential || client.Status != ClientActive || client.TenantID != request.TenantID || !containsGrant(client.GrantTypes, GrantRefreshToken) {
		return refreshState, RefreshExchangeResult{}, nil, ErrClientInvalid
	}
	input.Method = ClientAuthenticationMethod(trim(string(input.Method)))
	if !containsAuthenticationMethod(client.AuthenticationMethods, input.Method) || input.Method == AuthMethodNone {
		return refreshState, RefreshExchangeResult{}, nil, ErrClientInvalid
	}
	evidence, err := verifier.VerifyClientAuthentication(ctx, client, input)
	if err != nil || !validClientAuthenticationEvidence(client, input, evidence, m.now()) {
		return refreshState, RefreshExchangeResult{}, nil, ErrClientInvalid
	}
	return m.exchangeRefreshToken(ctx, oauthState, refreshMachine, refreshState, request, &evidence)
}

func (m *Machine) exchangeRefreshToken(ctx context.Context, oauthState State, refreshMachine *refresh.Machine, refreshState refresh.State, request RefreshExchangeRequest, evidence *ClientAuthenticationEvidence) (refresh.State, RefreshExchangeResult, []refresh.Event, error) {
	request.TenantID, request.ClientID = trim(request.TenantID), trim(request.ClientID)
	i := clientIndex(oauthState, request.ClientID)
	if i < 0 || refreshMachine == nil {
		return refreshState, RefreshExchangeResult{}, nil, ErrClientInvalid
	}
	client := oauthState.Clients[i]
	if client.Status != ClientActive || client.TenantID != request.TenantID || !containsGrant(client.GrantTypes, GrantRefreshToken) {
		return refreshState, RefreshExchangeResult{}, nil, ErrClientInvalid
	}
	if client.Type == ClientConfidential {
		if evidence == nil || evidence.ClientID != client.ID || !containsAuthenticationMethod(client.AuthenticationMethods, evidence.Method) {
			return refreshState, RefreshExchangeResult{}, nil, ErrClientInvalid
		}
	} else if client.Type != ClientPublic || evidence != nil {
		return refreshState, RefreshExchangeResult{}, nil, ErrClientInvalid
	}
	transition, err := refreshMachine.RotateForClient(ctx, refreshState, strings.TrimSpace(request.Token), request.ClientID, request.Actor)
	if err != nil {
		return refreshState, RefreshExchangeResult{}, nil, err
	}
	result := RefreshExchangeResult{ReplacementToken: transition.Plaintext, ReuseDetected: transition.Outcome == refresh.OutcomeReuseDetected}
	if len(transition.Events) > 0 {
		result.FamilyID = transition.Events[0].FamilyID
	}
	if result.ReuseDetected {
		return transition.State, result, transition.Events, nil
	}
	family, ok := refreshFamily(transition.State, result.FamilyID)
	methods := uniqueSorted(family.AuthenticationMethods)
	if !ok || family.Subject.TenantID != request.TenantID || family.ClientID != request.ClientID || !m.now().Before(family.ExpiresAt) || family.AuthenticatedAt.IsZero() || family.AuthenticatedAt.After(m.now()) || len(methods) == 0 || family.AuthenticationAssurance <= 0 {
		return refreshState, RefreshExchangeResult{}, nil, ErrInvalid
	}
	scopes := family.Scopes
	if len(request.Scopes) > 0 {
		if !subsetStrings(request.Scopes, family.Scopes) {
			return refreshState, RefreshExchangeResult{}, nil, ErrInvalid
		}
		scopes = uniqueSorted(request.Scopes)
	}
	audiences := family.Audience
	if len(request.Audiences) > 0 {
		if !subsetStrings(request.Audiences, family.Audience) || !subsetStrings(request.Audiences, client.AllowedAudiences) {
			return refreshState, RefreshExchangeResult{}, nil, ErrInvalid
		}
		audiences = uniqueSorted(request.Audiences)
	}
	if !subsetStrings(scopes, client.AllowedScopes) || !subsetStrings(audiences, client.AllowedAudiences) {
		return refreshState, RefreshExchangeResult{}, nil, ErrInvalid
	}
	result.Intent = TokenIssueIntent{TenantID: request.TenantID, ClientID: request.ClientID, SubjectID: family.Subject.ID, AuthorizationID: family.ID, Scopes: append([]string(nil), scopes...), Audiences: append([]string(nil), audiences...), AuthenticatedAt: family.AuthenticatedAt, AuthenticationMethods: methods, AuthenticationAssurance: family.AuthenticationAssurance}
	return transition.State, result, transition.Events, nil
}

func containsAuthenticationMethod(values []ClientAuthenticationMethod, target ClientAuthenticationMethod) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func refreshFamily(state refresh.State, id string) (refresh.Family, bool) {
	for _, family := range state.Families {
		if family.ID == id {
			return family, true
		}
	}
	return refresh.Family{}, false
}
