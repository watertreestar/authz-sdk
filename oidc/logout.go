package oidc

import (
	"context"
	"net/url"

	"github.com/watertreestar/authz-sdk/logout"
)

// LogoutHint is returned only after verifying an ID Token's signature, issuer,
// audience and session binding. An expired ID Token MAY be accepted by the
// host only when it can securely bind it to a current/recent session.
type LogoutHint struct {
	ClientID, TenantID, AccountID, SessionID, AppID string
}
type LogoutHintVerifier interface {
	VerifyLogoutHint(context.Context, string) (LogoutHint, error)
}

// LogoutClient contains trusted client registration, not request input.
type LogoutClient struct {
	ClientID               string
	TenantID               string
	PostLogoutRedirectURIs []string
}
type LogoutRequest struct {
	IDTokenHint           string
	ClientID              string
	PostLogoutRedirectURI string
	State                 string
}
type LogoutResult struct {
	Plan        logout.Result
	RedirectURI string
}
type LogoutService struct {
	Hints   LogoutHintVerifier
	Planner *logout.Planner
}

// Plan implements the ID-token-hint subset of RP-Initiated Logout. Requests
// without a hint require a host UI/confirmation flow and are not accepted here.
// The host MUST persist/execute the logout effects before redirecting.
func (s LogoutService) Plan(ctx context.Context, client LogoutClient, r LogoutRequest) (LogoutResult, error) {
	if s.Hints == nil || s.Planner == nil || r.IDTokenHint == "" || client.ClientID == "" || client.TenantID == "" || len(r.State) > 4096 {
		return LogoutResult{}, ErrInvalid
	}
	hint, err := s.Hints.VerifyLogoutHint(ctx, r.IDTokenHint)
	if err != nil {
		return LogoutResult{}, err
	}
	if hint.ClientID != client.ClientID || hint.TenantID != client.TenantID || hint.AccountID == "" || hint.SessionID == "" || hint.AppID == "" || (r.ClientID != "" && r.ClientID != hint.ClientID) {
		return LogoutResult{}, ErrDenied
	}
	redirect := ""
	if r.PostLogoutRedirectURI != "" {
		if !has(client.PostLogoutRedirectURIs, r.PostLogoutRedirectURI) {
			return LogoutResult{}, ErrDenied
		}
		u, err := url.Parse(r.PostLogoutRedirectURI)
		// This SDK's redirect policy is deliberately HTTPS-only.
		if err != nil || !secureURL(r.PostLogoutRedirectURI) {
			return LogoutResult{}, ErrInvalid
		}
		q, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			return LogoutResult{}, ErrInvalid
		}
		q.Del("state")
		if r.State != "" {
			q.Set("state", r.State)
		}
		u.RawQuery = q.Encode()
		redirect = u.String()
	}
	plan, err := s.Planner.Plan(logout.Request{Scope: logout.ScopeLocal, TenantID: hint.TenantID, AppID: hint.AppID, AccountID: hint.AccountID, SessionID: hint.SessionID}, hint.AccountID)
	if err != nil {
		return LogoutResult{}, err
	}
	return LogoutResult{Plan: plan, RedirectURI: redirect}, nil
}
