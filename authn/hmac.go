package authn

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/replay"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

const CredentialHMAC = "hmac"

// HMACRequest is the exact request envelope covered by a signature. HTTP
// adapters preserve the raw query so every transmitted query byte is bound;
// other transports must define one deterministic query representation. The
// SDK serializes the named fields to an unambiguous canonical form.
type HMACRequest struct {
	KeyID      string `json:"key_id"`
	Nonce      string `json:"nonce"`
	SignedAt   string `json:"signed_at"`
	Method     string `json:"method"`
	Path       string `json:"path"`
	Query      string `json:"query"`
	BodyDigest string `json:"body_digest"`
}

type HMACIdentity struct {
	Principal    Principal
	CredentialID string
	Provider     string
	Assurance    int
}

type HMACVerifier interface {
	VerifyHMAC(context.Context, HMACRequest, []byte, string) (HMACIdentity, error)
}

type HMACReplayProtector interface {
	UseHMACNonce(context.Context, string, string, time.Time) (bool, error)
}

type HMACAuthenticator struct {
	verifier HMACVerifier
	reserve  func(context.Context, string, string, time.Time) (bool, error)
	maxSkew  time.Duration
	now      func() time.Time
}

type HMACOption func(*HMACAuthenticator)

func WithHMACClock(now func() time.Time) HMACOption {
	return func(authenticator *HMACAuthenticator) {
		if now != nil {
			authenticator.now = now
		}
	}
}

func WithHMACMaximumSkew(value time.Duration) HMACOption {
	return func(authenticator *HMACAuthenticator) { authenticator.maxSkew = value }
}

func NewHMACAuthenticator(verifier HMACVerifier, replay HMACReplayProtector, options ...HMACOption) (*HMACAuthenticator, error) {
	if verifier == nil || replay == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	authenticator := &HMACAuthenticator{verifier: verifier, reserve: replay.UseHMACNonce, maxSkew: 5 * time.Minute, now: time.Now}
	for _, option := range options {
		if option != nil {
			option(authenticator)
		}
	}
	if authenticator.maxSkew <= 0 {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	return authenticator, nil
}

// NewHMACAuthenticatorWithReplayProtector uses the unified atomic replay
// boundary. New integrations should prefer this constructor.
func NewHMACAuthenticatorWithReplayProtector(verifier HMACVerifier, protector replay.Protector, options ...HMACOption) (*HMACAuthenticator, error) {
	if verifier == nil || protector == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	reserve := func(ctx context.Context, keyID, nonce string, expiresAt time.Time) (bool, error) {
		key, err := replay.Key(keyID, nonce)
		if err != nil {
			return false, err
		}
		return protector.Reserve(ctx, replay.NamespaceHMACNonce, key, expiresAt)
	}
	authenticator := &HMACAuthenticator{verifier: verifier, reserve: reserve, maxSkew: 5 * time.Minute, now: time.Now}
	for _, option := range options {
		if option != nil {
			option(authenticator)
		}
	}
	if authenticator.maxSkew <= 0 {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	return authenticator, nil
}

func (a *HMACAuthenticator) Name() string       { return "hmac" }
func (a *HMACAuthenticator) Method() AuthMethod { return MethodHMAC }

func (a *HMACAuthenticator) Authenticate(ctx context.Context, request AuthRequest) AuthResult {
	credential, result := singleCredential(request.Credentials, CredentialHMAC)
	if result.Status != AuthAuthenticated {
		return result
	}
	envelope := HMACRequest{
		KeyID: strings.TrimSpace(credential.Attributes["key_id"]), Nonce: strings.TrimSpace(credential.Attributes["nonce"]),
		SignedAt: strings.TrimSpace(credential.Attributes["signed_at"]), Method: strings.ToUpper(strings.TrimSpace(credential.Attributes["method"])),
		Path: credential.Attributes["path"], Query: credential.Attributes["query"], BodyDigest: strings.TrimSpace(credential.Attributes["body_digest"]),
	}
	signature := strings.TrimSpace(credential.Value)
	signedAt, err := time.Parse(time.RFC3339Nano, envelope.SignedAt)
	now := a.now().UTC()
	if err != nil || envelope.KeyID == "" || envelope.Nonce == "" || envelope.Method == "" || envelope.Path == "" || envelope.BodyDigest == "" || signature == "" || request.TenantID == "" ||
		signedAt.UTC().Before(now.Add(-a.maxSkew)) || signedAt.UTC().After(now.Add(a.maxSkew)) {
		return Rejected(ErrInvalidCredentials)
	}
	canonical, err := json.Marshal(envelope)
	if err != nil {
		return Rejected(ErrInvalidCredentials)
	}
	identity, err := a.verifier.VerifyHMAC(ctx, envelope, canonical, signature)
	if err != nil {
		if sdkerr.ClassOf(err) == sdkerr.ClassUnavailable {
			return Rejected(fmt.Errorf("%w: %v", ErrAuthenticationUnavailable, err))
		}
		return Rejected(ErrInvalidCredentials)
	}
	if identity.Principal.ID == "" || (identity.Principal.Type != PrincipalUser && identity.Principal.Type != PrincipalService) || identity.Principal.TenantID != request.TenantID || identity.CredentialID == "" || identity.Assurance <= 0 {
		return Rejected(ErrInvalidCredentials)
	}
	used, err := a.reserve(ctx, envelope.KeyID, envelope.Nonce, signedAt.UTC().Add(a.maxSkew))
	if err != nil {
		return Rejected(fmt.Errorf("%w: hmac replay protection unavailable", ErrAuthenticationUnavailable))
	}
	if !used {
		return Rejected(ErrInvalidCredentials)
	}
	return AuthenticatedContext(SecurityContext{
		Principal: identity.Principal.Clone(),
		Credential: CredentialContext{ScopeUnrestricted: true, AudienceUnrestricted: true, Kind: CredentialHMAC, AppID: request.AppID, CredentialID: identity.CredentialID,
			Evidence: []AuthenticationEvidence{{Method: MethodHMAC, Provider: identity.Provider, VerificationID: envelope.Nonce, Assurance: identity.Assurance, AuthenticatedAt: signedAt.UTC()}},
		},
	})
}
