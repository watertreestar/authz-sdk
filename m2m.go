package authz

import (
	"fmt"
	authn "github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/sdkerr"
	"slices"
	"sort"
	"strings"
	"time"
)

var (
	ErrInvalidClient            = sdkerr.New(sdkerr.CodeCredentialInvalid, sdkerr.ClassUnauthenticated, "invalid client")
	ErrScopeNotGranted          = sdkerr.New(sdkerr.CodeAuthorizationDenied, sdkerr.ClassPermissionDenied, "requested scope is not granted")
	ErrAudienceNotAllowed       = sdkerr.New(sdkerr.CodeAuthAudienceMismatch, sdkerr.ClassPermissionDenied, "audience is not allowed")
	ErrInvalidTokenIdentity     = sdkerr.New(sdkerr.CodeTokenInvalid, sdkerr.ClassUnauthenticated, "invalid token identity")
	ErrInvalidClientCredentials = sdkerr.New(sdkerr.CodeAuthInvalidCredentials, sdkerr.ClassUnauthenticated, "invalid client credentials")
	ErrTokenIssuance            = sdkerr.New(sdkerr.CodeTokenUnavailable, sdkerr.ClassUnavailable, "token issuance failed")
	ErrDelegationNotFound       = sdkerr.New(sdkerr.CodeDelegationNotFound, sdkerr.ClassNotFound, "delegation not found")
	ErrDelegationExpired        = sdkerr.New(sdkerr.CodeDelegationExpired, sdkerr.ClassFailedPrecondition, "delegation expired")
	ErrDelegationScopeExceeded  = sdkerr.New(sdkerr.CodeDelegationScopeExceeded, sdkerr.ClassPermissionDenied, "delegation scope exceeded")
)

// Client describes a machine identity registered with an authorization server.
// Secrets and private keys deliberately do not belong in SDK metadata.
type Client struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	TenantID         string            `json:"tenant_id,omitempty"`
	Enabled          bool              `json:"enabled"`
	GrantedScopes    []string          `json:"granted_scopes"`
	AllowedAudiences []string          `json:"allowed_audiences"`
	Attributes       map[string]string `json:"attributes,omitempty"`
}

// TokenIdentity is the normalized result of successful token verification.
type TokenIdentity struct {
	CredentialProfile       string
	SessionID               string
	RefreshFamilyID         string
	Lifecycle               *loginstate.Evaluation
	Subject                 authn.Principal
	Scopes                  []string
	Audience                []string
	Issuer                  string
	AppID                   string
	ClientID                string
	Nonce                   string
	TokenID                 string
	DelegationID            string
	AppGrantID              string
	IssuedAt                time.Time
	NotBefore               time.Time
	ExpiresAt               time.Time
	AuthenticatedAt         time.Time
	AuthenticationMethods   []string
	AuthenticationAssurance int
	AuthenticationVersion   uint64
}

func (i TokenIdentity) Validate(expectedAudience string, now time.Time) error {
	if i.Subject.Type != authn.PrincipalUser && i.Subject.Type != authn.PrincipalService {
		return fmt.Errorf("%w: unsupported subject type %q", ErrInvalidTokenIdentity, i.Subject.Type)
	}
	if strings.TrimSpace(i.Subject.ID) == "" {
		return fmt.Errorf("%w: subject id is required", ErrInvalidTokenIdentity)
	}
	if i.ExpiresAt.IsZero() || !now.Before(i.ExpiresAt) {
		return fmt.Errorf("%w: token is expired", ErrInvalidTokenIdentity)
	}
	if !i.NotBefore.IsZero() && now.Before(i.NotBefore) {
		return fmt.Errorf("%w: token is not active", ErrInvalidTokenIdentity)
	}
	if i.AuthenticationAssurance <= 0 || i.AuthenticatedAt.IsZero() || len(i.AuthenticationMethods) == 0 || i.AuthenticatedAt.After(now) {
		return fmt.Errorf("%w: invalid authentication evidence", ErrInvalidTokenIdentity)
	}
	if expectedAudience != "" && !contains(i.Audience, expectedAudience) {
		return fmt.Errorf("%w: %s", ErrAudienceNotAllowed, expectedAudience)
	}
	return nil
}

// ResolveClientScopes applies least privilege to a client-credentials request.
// Both grants and approved requests are expanded through permission dependencies.
// An empty requested list means all permissions granted to the client.
func (r *Registry) ResolveClientScopes(client Client, audience string, requested ...string) ([]string, error) {
	if strings.TrimSpace(client.ID) == "" || !client.Enabled {
		return nil, ErrInvalidClient
	}
	if !contains(client.AllowedAudiences, audience) {
		return nil, fmt.Errorf("%w: %s", ErrAudienceNotAllowed, audience)
	}

	granted, err := r.Expand(client.GrantedScopes...)
	if err != nil {
		return nil, err
	}
	if len(requested) == 0 {
		return granted, nil
	}

	grantedSet := make(map[string]struct{}, len(granted))
	for _, scope := range granted {
		grantedSet[scope] = struct{}{}
	}
	for _, scope := range uniqueStrings(requested) {
		if _, ok := grantedSet[scope]; !ok {
			return nil, fmt.Errorf("%w: %s", ErrScopeNotGranted, scope)
		}
	}

	approved, err := r.Expand(requested...)
	if err != nil {
		return nil, err
	}
	for _, scope := range approved {
		if _, ok := grantedSet[scope]; !ok {
			return nil, fmt.Errorf("%w: dependency %s", ErrScopeNotGranted, scope)
		}
	}
	sort.Strings(approved)
	return approved, nil
}

func contains(values []string, target string) bool {
	return slices.Contains(values, target)
}
