package oidc

import (
	"github.com/watertreestar/authz-sdk/oauthflow"
	"time"
)

// AuthorizationPolicy is trusted, per-client server configuration. Audiences
// are not taken from a non-standard browser request parameter.
type AuthorizationPolicy struct {
	TenantID, ClientID string
	Audiences          []string
}

func PrepareAuthorization(machine *oauthflow.Machine, state oauthflow.State, p AuthorizationPolicy, r oauthflow.AuthorizationRequest, receivedAt time.Time) (oauthflow.AuthorizationRequest, error) {
	if machine == nil || p.TenantID == "" || p.ClientID == "" || len(p.Audiences) == 0 || receivedAt.IsZero() || (r.ClientID != "" && r.ClientID != p.ClientID) || (r.TenantID != "" && r.TenantID != p.TenantID) || !has(r.Scopes, "openid") || len(r.Audiences) != 0 {
		return oauthflow.AuthorizationRequest{}, ErrInvalid
	}
	r.TenantID, r.ClientID, r.Audiences, r.RequestedAt = p.TenantID, p.ClientID, append([]string(nil), p.Audiences...), receivedAt
	// Deliberate SDK hardening: state/nonce and S256 are mandatory for all clients.
	if r.State == "" || r.Nonce == "" || r.CodeChallengeMethod != "S256" || r.CodeChallenge == "" {
		return oauthflow.AuthorizationRequest{}, ErrInvalid
	}
	if _, err := machine.ValidateAuthorizationRequest(state, r); err != nil {
		return oauthflow.AuthorizationRequest{}, err
	}
	return r, nil
}
