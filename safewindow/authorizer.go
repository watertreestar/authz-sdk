package safewindow

import (
	"context"
	"errors"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	authorization "github.com/watertreestar/authz-sdk/authz"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

type Query struct {
	Binding        loginstate.Binding
	TokenID, Scene string
}
type Provider interface {
	ResolveSafeWindow(context.Context, Query) (Snapshot, error)
}
type ProviderFunc func(context.Context, Query) (Snapshot, error)

func (f ProviderFunc) ResolveSafeWindow(ctx context.Context, q Query) (Snapshot, error) {
	return f(ctx, q)
}

type AuthorizerConfig struct {
	Base     core.SecurityAuthorizer
	Provider Provider
	Scenes   map[string]string // trusted permission -> exact scene, never client-selected
	Clock    func() time.Time
}
type Authorizer struct {
	base     core.SecurityAuthorizer
	provider Provider
	scenes   map[string]string
	now      func() time.Time
}

func NewAuthorizer(c AuthorizerConfig) (*Authorizer, error) {
	if c.Base == nil || c.Provider == nil || len(c.Scenes) == 0 {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	scenes := make(map[string]string, len(c.Scenes))
	for p, s := range c.Scenes {
		if !validID(p) || !validID(s) {
			return nil, sdkerr.ErrInvalidConfiguration
		}
		scenes[p] = s
	}
	if c.Clock == nil {
		c.Clock = time.Now
	}
	return &Authorizer{base: c.Base, provider: c.Provider, scenes: scenes, now: c.Clock}, nil
}

// AuthorizeSecurity requires both base permission and the scene window. Map
// every protected permission, including alternate routes. This strict-session
// adapter rejects delegated/service credentials on protected operations.
func (a *Authorizer) AuthorizeSecurity(ctx context.Context, s authn.SecurityContext, permission string, target resource.Resource) (authorization.Decision, error) {
	if a == nil {
		return authorization.Deny("safe_configuration_invalid", "safe"), sdkerr.ErrInvalidConfiguration
	}
	if ctx == nil {
		return authorization.Deny("invalid_context", "safe"), sdkerr.ErrInvalidArgument
	}
	if !validID(permission) {
		return authorization.Deny("invalid_permission", "safe"), sdkerr.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return authorization.Deny("cancelled", "safe"), err
	}
	scene, protected := a.scenes[permission]
	var query Query
	if protected {
		var err error
		query, err = safeQuery(s, target, scene)
		if err != nil {
			return authorization.Deny("safe_binding_invalid", "safe"), err
		}
	}
	d, err := a.base.AuthorizeSecurity(ctx, s, permission, target)
	if ctx.Err() != nil {
		return safeDeny(d, "cancelled"), ctx.Err()
	}
	if err != nil {
		return safeDeny(d, "authorization_error"), err
	}
	if !d.Allowed() || !protected {
		return d, nil
	}
	snapshot, err := a.provider.ResolveSafeWindow(ctx, query)
	if ctx.Err() != nil {
		return safeDeny(d, "cancelled"), ctx.Err()
	}
	if err != nil {
		return a.denied(d, s, permission, scene, ErrUnavailable), errors.Join(ErrUnavailable, err)
	}
	access := snapshot.Login.Token.Access
	if snapshot.State.Binding != query.Binding || snapshot.Policy.Scene != scene || access.Binding != query.Binding || access.TokenID != query.TokenID || !access.ExpiresAt.Equal(s.Credential.ExpiresAt) {
		return a.denied(d, s, permission, scene, ErrInvalid), ErrInvalid
	}
	if _, err := CheckSafe(snapshot, access, a.now()); err != nil {
		return a.denied(d, s, permission, scene, err), err
	}
	return d, nil // keep Modify constraints and base audit; no global MFA upgrade
}

func safeQuery(s authn.SecurityContext, target resource.Resource, scene string) (Query, error) {
	c, e := s.Credential, s.Credential.Lifecycle
	if s.Principal.Type != authn.PrincipalUser || s.Principal.Actor != nil || c.DelegationID != "" || c.AppGrantID != "" || c.CredentialProfile != loginstate.UserSessionProfile || e == nil || e.Binding.Validate() != nil {
		return Query{}, loginstate.ErrBindingInvalid
	}
	b := e.Binding
	if b.SubjectID != s.Principal.ID || b.TenantID != s.Principal.TenantID || b.TenantID != target.TenantID || b.AppID != target.AppID || c.Issuer != b.Issuer || c.AppID != b.AppID || c.ClientID != b.ClientID || c.SessionID != b.SessionID || c.RefreshFamilyID != b.FamilyID || !validID(c.TokenID) {
		return Query{}, loginstate.ErrBindingInvalid
	}
	return Query{Binding: b, TokenID: c.TokenID, Scene: scene}, nil
}
func safeDeny(base authorization.Decision, reason string) authorization.Decision {
	d := authorization.Deny(reason, "safe")
	d.AuditEvents = audit.Clone(base.AuditEvents)
	return d
}
func (a *Authorizer) denied(base authorization.Decision, s authn.SecurityContext, permission, scene string, err error) authorization.Decision {
	d := safeDeny(base, "scenario_verification_failed")
	d.AuditEvents = append(d.AuditEvents, audit.Event{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryAuthorization, Action: "safe.check", Outcome: audit.OutcomeDenied, Code: sdkerr.CodeOf(err), TenantID: s.Principal.TenantID, AppID: s.Credential.AppID, Subject: audit.Identity{Type: string(s.Principal.Type), ID: s.Principal.ID, TenantID: s.Principal.TenantID}, SessionID: s.Credential.SessionID, Permission: permission, At: a.now(), Details: map[string]string{"scene": scene}})
	return d
}
