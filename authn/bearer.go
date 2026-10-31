package authn

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"authz-sdk/sdkerr"
)

const CredentialBearer = "bearer"

// BearerIdentity is the transport-neutral result of bearer token verification.
type BearerIdentity struct {
	Principal       Principal
	Scopes          []string
	Audience        []string
	Issuer          string
	AppID           string
	ClientID        string
	CredentialID    string
	TokenID         string
	DelegationID    string
	AppGrantID      string
	ExpiresAt       time.Time
	AuthenticatedAt time.Time
	Methods         []AuthMethod
	Assurance       int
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
		return nil, sdkerr.ErrInvalidConfiguration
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
	assurance := identity.Assurance
	if identity.Principal.Assurance > assurance {
		assurance = identity.Principal.Assurance
	}
	evidence := make([]AuthenticationEvidence, 0, len(identity.Methods)+1)
	for _, method := range identity.Methods {
		evidence = append(evidence, AuthenticationEvidence{Method: method, Assurance: assurance, AuthenticatedAt: identity.AuthenticatedAt})
	}
	evidence = append(evidence, AuthenticationEvidence{Method: MethodBearer, Assurance: assurance, AuthenticatedAt: identity.AuthenticatedAt})
	return AuthenticatedContext(SecurityContext{
		Principal: identity.Principal.Clone(),
		Credential: CredentialContext{
			Kind: CredentialBearer, AppID: identity.AppID, ClientID: identity.ClientID, CredentialID: identity.CredentialID,
			TokenID: identity.TokenID, DelegationID: identity.DelegationID, AppGrantID: identity.AppGrantID, Issuer: identity.Issuer,
			ScopeBound: true, Scopes: append([]string(nil), identity.Scopes...),
			AudienceBound: true, Audience: append([]string(nil), identity.Audience...),
			ExpiresAt: identity.ExpiresAt, Evidence: evidence,
		},
	}, MethodBearer, assurance)
}
