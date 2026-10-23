package authn

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

const CredentialBearer = "bearer"

// BearerIdentity is the transport-neutral result of bearer token verification.
type BearerIdentity struct {
	Principal Principal
	Scopes    []string
	Audience  []string
	Issuer    string
	TokenID   string
	ExpiresAt time.Time
}

// BearerVerifier verifies a bearer token for an expected audience.
type BearerVerifier interface {
	VerifyBearer(ctx context.Context, rawToken, expectedAudience string) (BearerIdentity, error)
}

// BearerAuthenticator adapts a BearerVerifier to Authenticator.
type BearerAuthenticator struct {
	verifier BearerVerifier
}

func NewBearerAuthenticator(verifier BearerVerifier) (*BearerAuthenticator, error) {
	if verifier == nil {
		return nil, errors.New("bearer verifier is required")
	}
	return &BearerAuthenticator{verifier: verifier}, nil
}

func (a *BearerAuthenticator) Name() string       { return "bearer" }
func (a *BearerAuthenticator) Method() AuthMethod { return MethodBearer }

func (a *BearerAuthenticator) Authenticate(ctx context.Context, req AuthRequest) AuthResult {
	credential, result := singleCredential(req.Credentials, CredentialBearer)
	if result.Status != AuthAuthenticated {
		return result
	}

	rawToken := strings.TrimSpace(credential.Value)
	if rawToken == "" {
		return Rejected(fmt.Errorf("%w: empty bearer token", ErrInvalidCredentials))
	}
	identity, err := a.verifier.VerifyBearer(ctx, rawToken, req.ExpectedAudience)
	if err != nil {
		if errors.Is(err, ErrAuthenticationUnavailable) {
			return Rejected(err)
		}
		return Rejected(fmt.Errorf("%w: bearer verification failed: %v", ErrInvalidCredentials, err))
	}
	return Authenticated(identity.Principal.Clone(), MethodBearer, identity.Principal.Assurance)
}
