package oidc

import (
	"context"
	"strings"

	"github.com/watertreestar/authz-sdk/jose"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

// UserSessionRevoker is implemented by a host atomic lifecycle adapter, not a
// token-only CAS backend. It must validate token ownership and atomically revoke
// the actual session/family chain. Unknown tokens return ErrUnknownToken.
type UserSessionRevoker interface {
	RevokeUserSessionToken(context.Context, Caller, string) error
}

// UserSessionBackend performs access JWT introspection through the same strict
// verifier as resource APIs and UserInfo. It never substitutes the old tracked-
// token-only backend for lifecycle checks. Refresh introspection requires a
// separate secret-verifying lifecycle adapter; it is not inferred from a hint.
type UserSessionBackend struct {
	verifier   *jose.Verifier
	authorizer TokenOperationAuthorizer
	revoker    UserSessionRevoker
}

func NewUserSessionBackend(verifier *jose.Verifier, authorizer TokenOperationAuthorizer, revoker UserSessionRevoker) (*UserSessionBackend, error) {
	if verifier == nil || !verifier.RequiresUserSession() || authorizer == nil || revoker == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	return &UserSessionBackend{verifier: verifier, authorizer: authorizer, revoker: revoker}, nil
}

func (b *UserSessionBackend) Authorize(ctx context.Context, c Caller, op Operation) error {
	if c.TenantID == "" || c.ClientID == "" || (op != OperationIntrospect && op != OperationRevoke) {
		return ErrDenied
	}
	return b.authorizer.Authorize(ctx, c, op)
}
func (b *UserSessionBackend) Introspect(ctx context.Context, c Caller, raw, hint string) (TokenInfo, error) {
	if err := b.Authorize(ctx, c, OperationIntrospect); err != nil {
		return TokenInfo{}, err
	}
	identity, err := b.verifier.VerifyToken(ctx, raw, "")
	if err != nil {
		if sdkerr.ClassOf(err) == sdkerr.ClassUnavailable {
			return TokenInfo{}, err
		}
		return TokenInfo{}, ErrUnknownToken
	}
	if identity.Lifecycle == nil || identity.Subject.TenantID != c.TenantID || (identity.ClientID != c.ClientID && !has(identity.Audience, c.ClientID)) {
		return TokenInfo{}, ErrUnknownToken
	}
	subject, err := PublicSubject(identity.Issuer, identity.Subject.TenantID, identity.Subject.ID)
	if err != nil {
		return TokenInfo{}, err
	}
	return TokenInfo{Active: true, Scope: strings.Join(identity.Scopes, " "), ClientID: identity.ClientID, Subject: subject, Audience: append([]string(nil), identity.Audience...), Issuer: identity.Issuer, TokenType: "Bearer", ExpiresAt: identity.ExpiresAt.Unix(), IssuedAt: identity.IssuedAt.Unix(), NotBefore: identity.NotBefore.Unix(), TokenID: identity.TokenID}, nil
}
func (b *UserSessionBackend) Revoke(ctx context.Context, c Caller, raw, hint string) error {
	if err := b.Authorize(ctx, c, OperationRevoke); err != nil {
		return err
	}
	return b.revoker.RevokeUserSessionToken(ctx, c, raw)
}
