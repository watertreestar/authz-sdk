package loginflow

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/credential/refresh"
	"github.com/watertreestar/authz-sdk/oidc"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

// RefreshIntrospectionSource resolves a complete authoritative namespace from
// an UNTRUSTED locator. It must isolate tenants, limit lookup work and return
// ErrUnknownToken for absent tokens; never trust locator ownership alone.
type RefreshIntrospectionSource interface {
	LoadRefreshIntrospection(context.Context, oidc.Caller, string) (RefreshSnapshot, error)
}

type RefreshIntrospector struct {
	Source     RefreshIntrospectionSource
	Machine    *refresh.Machine
	Authorizer oidc.TokenOperationAuthorizer
	Clock      func() time.Time
}

// Introspect validates caller authorization, FULL secret digest and current
// lifecycle without rotation, randomness, touching activity or state mutation.
// It can be dispatched by a host backend only for opaque rt_ tokens; hints must
// not bypass validation. Outages remain unavailable, not inactive.
func (i RefreshIntrospector) Introspect(ctx context.Context, c oidc.Caller, raw string) (oidc.TokenInfo, error) {
	if i.Source == nil || i.Machine == nil || i.Authorizer == nil || i.Clock == nil {
		return oidc.TokenInfo{}, sdkerr.ErrInvalidConfiguration
	}
	if c.TenantID == "" || c.ClientID == "" {
		return oidc.TokenInfo{}, oidc.ErrDenied
	}
	if err := i.Authorizer.Authorize(ctx, c, oidc.OperationIntrospect); err != nil {
		return oidc.TokenInfo{}, err
	}
	input, err := i.Source.LoadRefreshIntrospection(ctx, c, raw)
	if err != nil {
		if errors.Is(err, oidc.ErrUnknownToken) {
			return oidc.TokenInfo{}, nil
		}
		return oidc.TokenInfo{}, loginstate.ErrUnavailable
	}
	s := input.State
	if s.Scope.TenantID != c.TenantID || s.Security.ClientID != c.ClientID {
		return oidc.TokenInfo{}, nil
	}
	if err := validateNamespace(s); err != nil {
		return oidc.TokenInfo{}, nil
	}
	f, t, err := i.Machine.InspectForClient(ctx, s.Refresh, raw, c.ClientID)
	if err != nil {
		if sdkerr.ClassOf(err) == sdkerr.ClassUnavailable {
			return oidc.TokenInfo{}, err
		}
		return oidc.TokenInfo{}, nil
	}
	if f.LoginBinding == nil || f.LoginBinding.Scope() != s.Scope || t.Status != refresh.TokenCurrent || f.Status != refresh.FamilyActive || !s.Policy.Lifetime.AllowRefresh {
		return oidc.TokenInfo{}, nil
	}
	now := i.Clock()
	if now.IsZero() {
		return oidc.TokenInfo{}, loginstate.ErrUnavailable
	}
	b := *f.LoginBinding
	var sr loginstate.SessionRoot
	var fr loginstate.FamilyRoot
	for _, v := range s.SessionRoots {
		if v.Binding == b {
			sr = v
		}
	}
	for _, v := range s.FamilyRoots {
		if v.Binding == b {
			fr = v
		}
	}
	// This internal projection is only for sharing lifecycle rules; it is never
	// returned or accepted as a JWT. Actual secret was verified above.
	a := loginstate.Access{Profile: loginstate.UserSessionProfile, Binding: b, TokenID: t.ID, IssuedAt: t.IssuedAt, NotBefore: t.IssuedAt, ExpiresAt: f.ExpiresAt, AuthenticatedAt: f.AuthenticatedAt, Methods: f.AuthenticationMethods, Assurance: f.AuthenticationAssurance, Scopes: f.Scopes, Audience: f.Audience}
	_, err = loginstate.EvaluateLifecycle(a, loginstate.Snapshot{Token: loginstate.TokenRecord{Access: a.Clone(), Kind: "access_token", Version: f.Version}, Session: sr, Family: fr, Security: s.Security, Policy: loginstate.Policy{SessionAbsoluteTTL: s.Policy.Lifetime.SessionAbsoluteTTL, SessionIdleTTL: s.Policy.Lifetime.SessionIdleTTL}}, now)
	if err != nil {
		return oidc.TokenInfo{}, nil
	}
	for _, method := range f.AuthenticationMethods {
		if s.Policy.Lifetime.MethodDisabled(method) {
			return oidc.TokenInfo{}, nil
		}
	}
	subject, err := oidc.PublicSubject(b.Issuer, b.TenantID, b.SubjectID)
	if err != nil {
		return oidc.TokenInfo{}, err
	}
	return oidc.TokenInfo{Active: true, Scope: strings.Join(f.Scopes, " "), ClientID: f.ClientID, Subject: subject, Audience: append([]string(nil), f.Audience...), Issuer: b.Issuer, ExpiresAt: f.ExpiresAt.Unix(), IssuedAt: t.IssuedAt.Unix(), NotBefore: t.IssuedAt.Unix(), TokenID: t.ID}, nil
}
