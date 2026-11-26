package oidc

import (
	"context"
	"time"

	"github.com/watertreestar/authz-sdk/jose"
	"github.com/watertreestar/authz-sdk/logout"
)

// SessionBinding comes from the host session snapshot, not ID Token claims.
type SessionBinding struct {
	Issuer, ClientID, TenantID, AccountID, SessionID, AppID string
	Active                                                  bool
	ExpiresAt                                               time.Time
}
type SessionBindingSource interface {
	LoadSessionBinding(context.Context, string, string) (SessionBinding, error)
}

// BoundLogoutHintVerifier supports currently valid ID Token hints. Expired hint
// support requires a separate explicit host policy and is not enabled here.
type BoundLogoutHintVerifier struct {
	Verifier                *jose.Verifier
	Sessions                SessionBindingSource
	Issuer, ClientID, Nonce string
	Clock                   func() time.Time
}

func (v BoundLogoutHintVerifier) VerifyLogoutHint(ctx context.Context, raw string) (LogoutHint, error) {
	if v.Verifier == nil || v.Sessions == nil || v.ClientID == "" || !secureURL(v.Issuer) {
		return LogoutHint{}, ErrInvalid
	}
	c, err := v.Verifier.VerifyIDToken(ctx, raw, jose.IDTokenValidation{ClientID: v.ClientID, Nonce: v.Nonce})
	if err != nil {
		return LogoutHint{}, err
	}
	if c.Issuer != v.Issuer || c.SessionID == "" {
		return LogoutHint{}, ErrDenied
	}
	s, err := v.Sessions.LoadSessionBinding(ctx, v.Issuer, c.SessionID)
	if err != nil {
		return LogoutHint{}, err
	}
	now := time.Now()
	if v.Clock != nil {
		now = v.Clock()
	}
	sub, err := PublicSubject(v.Issuer, s.TenantID, s.AccountID)
	if err != nil || !s.Active || !now.Before(s.ExpiresAt) || s.Issuer != v.Issuer || s.ClientID != v.ClientID || s.SessionID != c.SessionID || s.AppID == "" || c.Subject != sub {
		return LogoutHint{}, ErrDenied
	}
	return LogoutHint{ClientID: s.ClientID, TenantID: s.TenantID, AccountID: s.AccountID, SessionID: s.SessionID, AppID: s.AppID}, nil
}

// LogoutCommitter atomically revalidates the session, revokes it, applies token
// effects and persists audit events. A stale/failed transaction returns error.
type LogoutCommitter interface {
	CommitLogout(context.Context, logout.Result) error
}

// Complete returns a redirect only AFTER successful host transaction. Plan is
// also available for hosts using their own transaction orchestration.
func (s LogoutService) Complete(ctx context.Context, client LogoutClient, r LogoutRequest, committer LogoutCommitter) (string, error) {
	if committer == nil {
		return "", ErrInvalid
	}
	result, err := s.Plan(ctx, client, r)
	if err != nil {
		return "", err
	}
	if err := committer.CommitLogout(ctx, result.Plan); err != nil {
		return "", err
	}
	return result.RedirectURI, nil
}
