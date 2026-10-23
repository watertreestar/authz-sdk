package authn

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

const CredentialMTLS = "mtls"

type MTLSIdentity struct {
	Principal Principal
	Assurance int
}

type MTLSVerifier interface {
	VerifyMTLS(ctx context.Context, fingerprint string, attributes map[string]string) (MTLSIdentity, error)
}

type MTLSAuthenticator struct{ verifier MTLSVerifier }

func NewMTLSAuthenticator(verifier MTLSVerifier) (*MTLSAuthenticator, error) {
	if verifier == nil {
		return nil, errors.New("mtls verifier is required")
	}
	return &MTLSAuthenticator{verifier: verifier}, nil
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
	return Authenticated(identity.Principal.Clone(), MethodMTLS, identity.Assurance)
}
