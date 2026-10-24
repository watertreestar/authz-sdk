package authz

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

var (
	ErrInvalidClient            = errors.New("invalid client")
	ErrScopeNotGranted          = errors.New("requested scope is not granted")
	ErrAudienceNotAllowed       = errors.New("audience is not allowed")
	ErrInvalidTokenIdentity     = errors.New("invalid token identity")
	ErrInvalidClientCredentials = errors.New("invalid client credentials")
	ErrTokenIssuance            = errors.New("token issuance failed")
	ErrDelegationNotFound       = errors.New("delegation not found")
	ErrDelegationExpired        = errors.New("delegation expired")
	ErrDelegationScopeExceeded  = errors.New("delegation scope exceeded")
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
	Subject                 Subject
	Scopes                  []string
	Audience                []string
	Issuer                  string
	AppID                   string
	TokenID                 string
	DelegationID            string
	IssuedAt                time.Time
	NotBefore               time.Time
	ExpiresAt               time.Time
	AuthenticatedAt         time.Time
	AuthenticationMethods   []string
	AuthenticationAssurance int
	AuthenticationVersion   uint64
}

func (i TokenIdentity) Validate(expectedAudience string, now time.Time) error {
	if i.Subject.Type != SubjectUser && i.Subject.Type != SubjectService {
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
	if i.AuthenticationAssurance < 0 || (!i.AuthenticatedAt.IsZero() && i.AuthenticatedAt.After(now)) {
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
