package authn

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/challenge"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

const (
	CredentialOIDCCallback = "oidc_callback"
	CredentialTOTP         = "totp"
	CredentialWebAuthn     = "webauthn"
	CredentialSMS          = "sms"
)

const maximumProofVerificationAge = 5 * time.Minute

// VerifiedProof is a non-secret result produced by a trusted host verifier.
// VerificationID must identify one verification/ceremony attempt and must not
// contain the assertion, OTP, SMS code, WebAuthn response, or other secret.
type VerifiedProof struct {
	Principal       Principal
	CredentialID    string
	Provider        string
	Issuer          string
	AppID           string
	VerificationID  string
	AuthenticatedAt time.Time
	VerifiedAt      time.Time
	Assurance       int
	UserVerified    bool
	ChallengeProof  challenge.Proof
}

// ProofVerifier performs protocol/secret verification owned by the host.
// Implementations for one-time factors must atomically consume replay state
// before returning a successful proof.
type ProofVerifier interface {
	VerifyAuthenticationProof(context.Context, AuthMethod, AuthRequest, Credential) (VerifiedProof, error)
}

type ProofVerifierFunc func(context.Context, AuthMethod, AuthRequest, Credential) (VerifiedProof, error)

func (f ProofVerifierFunc) VerifyAuthenticationProof(ctx context.Context, method AuthMethod, request AuthRequest, credential Credential) (VerifiedProof, error) {
	return f(ctx, method, request, credential)
}

// ProofAuthenticator adapts a host OIDC callback, TOTP, WebAuthn assertion,
// or SMS-code verifier to the common Authenticator contract.
type ProofAuthenticator struct {
	name           string
	method         AuthMethod
	credentialKind string
	verifier       ProofVerifier
	now            func() time.Time
}

type ProofOption func(*ProofAuthenticator)

func WithProofClock(now func() time.Time) ProofOption {
	return func(authenticator *ProofAuthenticator) {
		if now != nil {
			authenticator.now = now
		}
	}
}

func NewOIDCCallbackAuthenticator(verifier ProofVerifier, options ...ProofOption) (*ProofAuthenticator, error) {
	return newProofAuthenticator("oidc_callback", MethodOIDC, CredentialOIDCCallback, verifier, options...)
}

func NewTOTPAuthenticator(verifier ProofVerifier, options ...ProofOption) (*ProofAuthenticator, error) {
	return newProofAuthenticator("totp", MethodTOTP, CredentialTOTP, verifier, options...)
}

func NewWebAuthnAuthenticator(verifier ProofVerifier, options ...ProofOption) (*ProofAuthenticator, error) {
	return newProofAuthenticator("webauthn", MethodWebAuthn, CredentialWebAuthn, verifier, options...)
}

func NewSMSAuthenticator(verifier ProofVerifier, options ...ProofOption) (*ProofAuthenticator, error) {
	return newProofAuthenticator("sms", MethodSMS, CredentialSMS, verifier, options...)
}

func newProofAuthenticator(name string, method AuthMethod, kind string, verifier ProofVerifier, options ...ProofOption) (*ProofAuthenticator, error) {
	if verifier == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	authenticator := &ProofAuthenticator{name: name, method: method, credentialKind: kind, verifier: verifier, now: time.Now}
	for _, option := range options {
		if option != nil {
			option(authenticator)
		}
	}
	return authenticator, nil
}

func (a *ProofAuthenticator) Name() string       { return a.name }
func (a *ProofAuthenticator) Method() AuthMethod { return a.method }

func (a *ProofAuthenticator) Authenticate(ctx context.Context, request AuthRequest) AuthResult {
	credential, result := singleCredential(request.Credentials, a.credentialKind)
	if result.Status != AuthAuthenticated {
		return result
	}
	if request.TenantID == "" || request.AppID == "" || strings.TrimSpace(credential.Value) == "" {
		return Rejected(ErrInvalidCredentials)
	}
	proof, err := a.verifier.VerifyAuthenticationProof(ctx, a.method, request, credential)
	if err != nil {
		if sdkerr.ClassOf(err) == sdkerr.ClassUnavailable {
			return Rejected(fmt.Errorf("%w: %v", ErrAuthenticationUnavailable, err))
		}
		return Rejected(ErrInvalidCredentials)
	}
	now := a.now().UTC()
	if !validVerifiedProof(proof, a.method, request, now) {
		return Rejected(ErrInvalidCredentials)
	}
	return AuthenticatedContext(SecurityContext{
		Principal: proof.Principal.Clone(),
		Credential: CredentialContext{ScopeUnrestricted: true, AudienceUnrestricted: true,
			Kind: a.credentialKind, AppID: request.AppID, CredentialID: proof.CredentialID, Issuer: proof.Issuer,
			Evidence: []AuthenticationEvidence{{Method: a.method, Provider: proof.Provider, VerificationID: proof.VerificationID, Assurance: proof.Assurance, AuthenticatedAt: proof.AuthenticatedAt.UTC()}},
		},
	})
}

func validVerifiedProof(proof VerifiedProof, method AuthMethod, request AuthRequest, now time.Time) bool {
	if proof.Principal.Type != PrincipalUser || proof.Principal.ID == "" || proof.Principal.TenantID != request.TenantID ||
		proof.CredentialID == "" || proof.VerificationID == "" || proof.Assurance <= 0 || proof.AppID != request.AppID ||
		proof.AuthenticatedAt.IsZero() || proof.VerifiedAt.IsZero() {
		return false
	}
	authenticatedAt, verifiedAt := proof.AuthenticatedAt.UTC(), proof.VerifiedAt.UTC()
	if authenticatedAt.After(now) || verifiedAt.After(now) || now.Sub(verifiedAt) > maximumProofVerificationAge {
		return false
	}
	if method == MethodOIDC && (proof.Provider == "" || proof.Issuer == "") {
		return false
	}
	if challenge.ValidateProof(proof.ChallengeProof, now) != nil || proof.ChallengeProof.TenantID != request.TenantID || proof.ChallengeProof.BindingID != request.AppID || proof.ChallengeProof.ChallengeID != proof.VerificationID || proof.ChallengeProof.Purpose != proofPurpose(method) {
		return false
	}
	return method != MethodWebAuthn || proof.UserVerified
}

func proofPurpose(method AuthMethod) challenge.Purpose {
	switch method {
	case MethodOIDC:
		return challenge.PurposeOIDCNonce
	case MethodWebAuthn:
		return challenge.PurposeWebAuthn
	default:
		return challenge.PurposeOneTimeCode
	}
}
