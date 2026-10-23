package authn

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

const CredentialAPIKey = "api_key"

type APIKeyIdentity struct {
	Principal Principal
	ExpiresAt time.Time
	Revoked   bool
	Assurance int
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
		return nil, errors.New("api key verifier is required")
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
	return Authenticated(identity.Principal.Clone(), MethodAPIKey, identity.Assurance)
}
