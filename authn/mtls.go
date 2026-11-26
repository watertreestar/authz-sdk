package authn

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

const CredentialMTLS = "mtls"

type MTLSIdentity struct {
	Principal       Principal
	CredentialID    string
	AuthenticatedAt time.Time
	Assurance       int
}

type MTLSVerifier interface {
	VerifyMTLS(ctx context.Context, fingerprint string, attributes map[string]string) (MTLSIdentity, error)
}

type MTLSAuthenticator struct {
	verifier MTLSVerifier
	now      func() time.Time
}

func NewMTLSAuthenticator(verifier MTLSVerifier) (*MTLSAuthenticator, error) {
	if verifier == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	return &MTLSAuthenticator{verifier: verifier, now: time.Now}, nil
}

func (a *MTLSAuthenticator) Name() string       { return "mtls" }
func (a *MTLSAuthenticator) Method() AuthMethod { return MethodMTLS }

func (a *MTLSAuthenticator) Authenticate(ctx context.Context, req AuthRequest) AuthResult {
	credential, result := singleCredential(req.Credentials, CredentialMTLS)
	if result.Status != AuthAuthenticated {
		return result
	}
	fingerprint := strings.TrimSpace(credential.Value)
	if fingerprint == "" {
		return Rejected(fmt.Errorf("%w: empty certificate fingerprint", ErrInvalidCredentials))
	}
	identity, err := a.verifier.VerifyMTLS(ctx, fingerprint, credential.Attributes)
	if err != nil {
		if errors.Is(err, ErrAuthenticationUnavailable) {
			return Rejected(err)
		}
		return Rejected(fmt.Errorf("%w: mtls verification failed", ErrInvalidCredentials))
	}
	authenticatedAt := identity.AuthenticatedAt
	if authenticatedAt.IsZero() {
		authenticatedAt = a.now()
	}
	credentialID := identity.CredentialID
	if credentialID == "" {
		credentialID = fingerprint
	}
	return AuthenticatedContext(SecurityContext{
		Principal: identity.Principal.Clone(),
		Credential: CredentialContext{ScopeUnrestricted: true, AudienceUnrestricted: true,
			Kind: CredentialMTLS, CredentialID: credentialID,
			Evidence: []AuthenticationEvidence{{Method: MethodMTLS, Assurance: identity.Assurance, AuthenticatedAt: authenticatedAt}},
		},
	})
}
