package oauthflow

import (
	"context"
	"time"
)

// AuthenticateClient validates current registration and trusted verifier output.
// One-time assertion replay protection MUST be consumed by verifier before it
// returns. This function does not persist secrets or claim to roll that back.
func AuthenticateClient(ctx context.Context, c ClientDefinition, input ClientAuthenticationInput, v ClientAuthenticationVerifier, now time.Time) (ClientAuthenticationEvidence, error) {
	if v == nil || c.Type != ClientConfidential || c.Status != ClientActive || !containsAuthenticationMethod(c.AuthenticationMethods, input.Method) || input.Method == AuthMethodNone {
		return ClientAuthenticationEvidence{}, ErrClientInvalid
	}
	e, err := v.VerifyClientAuthentication(ctx, c, input)
	if err != nil {
		return ClientAuthenticationEvidence{}, err
	}
	if !validClientAuthenticationEvidence(c, input, e, now) {
		return ClientAuthenticationEvidence{}, ErrClientInvalid
	}
	return e, nil
}
