package authz

import (
	"context"
	"time"

	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

// TokenAuthnAdapter adapts the SDK TokenVerifier to authn.BearerVerifier.
type TokenAuthnAdapter struct {
	verifier TokenVerifier
	now      func() time.Time
}

// TokenAuthnAdapterOption customizes a TokenAuthnAdapter.
type TokenAuthnAdapterOption func(*TokenAuthnAdapter)

// WithTokenAuthnClock overrides the validation clock, primarily for tests.
func WithTokenAuthnClock(now func() time.Time) TokenAuthnAdapterOption {
	return func(adapter *TokenAuthnAdapter) {
		if now != nil {
			adapter.now = now
		}
	}
}

func NewTokenAuthnAdapter(verifier TokenVerifier, options ...TokenAuthnAdapterOption) (*TokenAuthnAdapter, error) {
	if verifier == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	adapter := &TokenAuthnAdapter{verifier: verifier, now: time.Now}
	for _, option := range options {
		if option != nil {
			option(adapter)
		}
	}
	return adapter, nil
}

func (a *TokenAuthnAdapter) VerifyBearer(ctx context.Context, rawToken, expectedAudience string) (authn.BearerIdentity, error) {
	identity, err := a.verifier.VerifyToken(ctx, rawToken, expectedAudience)
	if err != nil {
		return authn.BearerIdentity{}, err
	}
	if err := identity.Validate(expectedAudience, a.now()); err != nil {
		return authn.BearerIdentity{}, err
	}
	return authn.BearerIdentity{
		Principal: identity.Subject.Clone(),
		SessionID: identity.SessionID, RefreshFamilyID: identity.RefreshFamilyID, CredentialProfile: identity.CredentialProfile, Lifecycle: identity.Lifecycle,
		Scopes:          append([]string(nil), identity.Scopes...),
		Audience:        append([]string(nil), identity.Audience...),
		Issuer:          identity.Issuer,
		AppID:           identity.AppID,
		ClientID:        identity.ClientID,
		TokenID:         identity.TokenID,
		DelegationID:    identity.DelegationID,
		AppGrantID:      identity.AppGrantID,
		ExpiresAt:       identity.ExpiresAt,
		AuthenticatedAt: identity.AuthenticatedAt,
		Methods: func() []authn.AuthMethod {
			methods := make([]authn.AuthMethod, 0, len(identity.AuthenticationMethods))
			for _, method := range identity.AuthenticationMethods {
				methods = append(methods, authn.AuthMethod(method))
			}
			return methods
		}(),
		Assurance: identity.AuthenticationAssurance,
	}, nil
}
