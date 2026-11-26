package authn

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

const CredentialAPIKey = "api_key"

type APIKeyIdentity struct {
	Principal            Principal
	CredentialID         string
	ScopeUnrestricted    bool
	Scopes               []string
	AudienceUnrestricted bool
	Audience             []string
	ExpiresAt            time.Time
	AuthenticatedAt      time.Time
	Revoked              bool
	Assurance            int
}

type APIKeyVerifier interface {
	VerifyAPIKey(ctx context.Context, rawKey string) (APIKeyIdentity, error)
}

type APIKeyAuthenticator struct {
	verifier APIKeyVerifier
	now      func() time.Time
}

type APIKeyOption func(*APIKeyAuthenticator)

func WithAPIKeyClock(now func() time.Time) APIKeyOption {
	return func(a *APIKeyAuthenticator) {
		if now != nil {
			a.now = now
		}
	}
}

func NewAPIKeyAuthenticator(verifier APIKeyVerifier, options ...APIKeyOption) (*APIKeyAuthenticator, error) {
	if verifier == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	a := &APIKeyAuthenticator{verifier: verifier, now: time.Now}
	for _, option := range options {
		if option != nil {
			option(a)
		}
	}
	return a, nil
}

func (a *APIKeyAuthenticator) Name() string       { return "api_key" }
func (a *APIKeyAuthenticator) Method() AuthMethod { return MethodAPIKey }

func (a *APIKeyAuthenticator) Authenticate(ctx context.Context, req AuthRequest) AuthResult {
	credential, result := singleCredential(req.Credentials, CredentialAPIKey)
	if result.Status != AuthAuthenticated {
		return result
	}
	raw := strings.TrimSpace(credential.Value)
	if raw == "" {
		return Rejected(fmt.Errorf("%w: empty api key", ErrInvalidCredentials))
	}
	identity, err := a.verifier.VerifyAPIKey(ctx, raw)
	if err != nil {
		if errors.Is(err, ErrAuthenticationUnavailable) {
			return Rejected(err)
		}
		return Rejected(fmt.Errorf("%w: api key verification failed", ErrInvalidCredentials))
	}
	if identity.Revoked {
		return Rejected(ErrInvalidCredentials)
	}
	if !identity.ExpiresAt.IsZero() && !a.now().Before(identity.ExpiresAt) {
		return Rejected(ErrExpiredCredentials)
	}
	authenticatedAt := identity.AuthenticatedAt
	if authenticatedAt.IsZero() {
		authenticatedAt = a.now()
	}
	return AuthenticatedContext(SecurityContext{
		Principal: identity.Principal.Clone(),
		Credential: CredentialContext{
			Kind: CredentialAPIKey, CredentialID: identity.CredentialID,
			ScopeUnrestricted: identity.ScopeUnrestricted, Scopes: append([]string(nil), identity.Scopes...),
			AudienceUnrestricted: identity.AudienceUnrestricted, Audience: append([]string(nil), identity.Audience...),
			ExpiresAt: identity.ExpiresAt,
			Evidence:  []AuthenticationEvidence{{Method: MethodAPIKey, Assurance: identity.Assurance, AuthenticatedAt: authenticatedAt}},
		},
	})
}
