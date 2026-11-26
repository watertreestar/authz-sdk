package authn

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/credential"
	passwordcrypto "github.com/watertreestar/authz-sdk/credential/password"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

const CredentialPassword = "password"

var ErrPasswordIdentityUnavailable = sdkerr.New(sdkerr.CodeAuthUnavailable, sdkerr.ClassUnavailable, "password identity resolver unavailable")

type PasswordIdentity struct {
	Principal   Principal
	Credential  credential.Record
	AppID       string
	AuthVersion int64
}

type PasswordIdentityResolver interface {
	ResolvePasswordIdentity(ctx context.Context, tenantID, appID, provider, identifier string) (PasswordIdentity, error)
}

type PasswordVerifier interface {
	Verify(ctx context.Context, password []byte, verifier credential.Verifier) (passwordcrypto.Result, error)
}

type PasswordAuthenticator struct {
	resolver  PasswordIdentityResolver
	verifier  PasswordVerifier
	assurance int
	now       func() time.Time
}

type PasswordOption func(*PasswordAuthenticator)

func WithPasswordAssurance(value int) PasswordOption {
	return func(authenticator *PasswordAuthenticator) { authenticator.assurance = value }
}

func WithPasswordClock(now func() time.Time) PasswordOption {
	return func(authenticator *PasswordAuthenticator) {
		if now != nil {
			authenticator.now = now
		}
	}
}

func NewPasswordAuthenticator(resolver PasswordIdentityResolver, verifier PasswordVerifier, options ...PasswordOption) (*PasswordAuthenticator, error) {
	if resolver == nil || verifier == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	authenticator := &PasswordAuthenticator{resolver: resolver, verifier: verifier, assurance: 1, now: time.Now}
	for _, option := range options {
		if option != nil {
			option(authenticator)
		}
	}
	if authenticator.assurance < 0 {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	return authenticator, nil
}

func (a *PasswordAuthenticator) Name() string       { return "password" }
func (a *PasswordAuthenticator) Method() AuthMethod { return MethodPassword }

func (a *PasswordAuthenticator) Authenticate(ctx context.Context, request AuthRequest) AuthResult {
	value, result := singleCredential(request.Credentials, CredentialPassword)
	if result.Status != AuthAuthenticated {
		return result
	}
	identifier := strings.TrimSpace(value.Attributes["identifier"])
	provider := strings.TrimSpace(value.Attributes["provider"])
	if provider == "" {
		provider = "local"
	}
	appID := request.AppID
	if credentialAppID := strings.TrimSpace(value.Attributes["app_id"]); credentialAppID != "" && credentialAppID != appID {
		return Rejected(ErrInvalidCredentials)
	}
	if identifier == "" || value.Value == "" || request.TenantID == "" {
		return Rejected(ErrInvalidCredentials)
	}
	identity, err := a.resolver.ResolvePasswordIdentity(ctx, request.TenantID, appID, provider, identifier)
	if err != nil {
		if sdkerr.ClassOf(err) == sdkerr.ClassUnavailable {
			return Rejected(fmt.Errorf("%w: %v", ErrPasswordIdentityUnavailable, err))
		}
		return Rejected(ErrInvalidCredentials)
	}
	if identity.Principal.Type != PrincipalUser || identity.Principal.ID == "" || identity.Principal.TenantID != request.TenantID ||
		(identity.AppID != "" && identity.AppID != appID) ||
		identity.Credential.Kind != credential.KindPassword || identity.Credential.Status != credential.StatusActive ||
		identity.Credential.Subject.Type != credential.SubjectUser || identity.Credential.Subject.ID != identity.Principal.ID ||
		identity.Credential.Subject.TenantID != identity.Principal.TenantID {
		return Rejected(ErrInvalidCredentials)
	}
	now := a.now()
	if !identity.Credential.ExpiresAt.IsZero() && !now.Before(identity.Credential.ExpiresAt) {
		return Rejected(ErrExpiredCredentials)
	}
	secret := []byte(value.Value)
	verified, err := a.verifier.Verify(ctx, secret, identity.Credential.Verifier)
	clear(secret)
	if err != nil {
		if errors.Is(err, passwordcrypto.ErrPepperUnavailable) {
			return Rejected(fmt.Errorf("%w: password verifier unavailable", ErrAuthenticationUnavailable))
		}
		return Rejected(ErrInvalidCredentials)
	}
	if !verified.Valid {
		return Rejected(ErrInvalidCredentials)
	}
	principal := identity.Principal.Clone()
	if principal.Attributes == nil {
		principal.Attributes = make(map[string]any)
	}
	principal.Attributes["auth_version"] = identity.AuthVersion
	security := SecurityContext{
		Principal: principal,
		Credential: CredentialContext{
			Kind: CredentialPassword, AppID: appID, CredentialID: identity.Credential.ID,
			ScopeUnrestricted: identity.Credential.ScopeUnrestricted, Scopes: append([]string(nil), identity.Credential.Scopes...),
			AudienceUnrestricted: identity.Credential.AudienceUnrestricted, Audience: append([]string(nil), identity.Credential.Audience...),
			ExpiresAt: identity.Credential.ExpiresAt,
			Evidence:  []AuthenticationEvidence{{Method: MethodPassword, Provider: provider, Assurance: a.assurance, AuthenticatedAt: now}},
		},
	}
	if verified.NeedsRehash {
		security.CredentialEffects = []CredentialEffect{{Type: CredentialEffectRehashRequired, CredentialID: identity.Credential.ID}}
	}
	return AuthenticatedContext(security)
}
