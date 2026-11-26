package authz

import (
	"context"
	"fmt"
	authn "github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/lifetime"
	"github.com/watertreestar/authz-sdk/sdkerr"
	"sort"
	"strings"
	"time"
)

type DelegationApproval struct {
	ID        string
	Scopes    []string
	ExpiresAt time.Time
}

type DelegationValidator interface {
	ValidateDelegation(ctx context.Context, actor, subject authn.Principal, targetAudience string, requestedScopes []string) (DelegationApproval, error)
}

type TokenExchangeRequest struct {
	SubjectToken   string
	SourceAudience string
	TargetAudience string
	Actor          authn.Principal
	Scopes         []string
}

type TokenExchangeService struct {
	verifier  TokenVerifier
	issuer    TokenIssuer
	validator DelegationValidator
	resolver  lifetime.Resolver
	policies  []lifetime.Policy
	now       func() time.Time
}

func NewTokenExchangeService(verifier TokenVerifier, issuer TokenIssuer, validator DelegationValidator, policies ...lifetime.Policy) (*TokenExchangeService, error) {
	if verifier == nil || issuer == nil || validator == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	return &TokenExchangeService{verifier: verifier, issuer: issuer, validator: validator, policies: append([]lifetime.Policy(nil), policies...), now: time.Now}, nil
}

func (s *TokenExchangeService) Exchange(ctx context.Context, request TokenExchangeRequest) (IssuedToken, error) {
	if strings.TrimSpace(request.SubjectToken) == "" || strings.TrimSpace(request.SourceAudience) == "" || strings.TrimSpace(request.TargetAudience) == "" {
		return IssuedToken{}, fmt.Errorf("%w: subject token, source audience, and target audience are required", ErrInvalidTokenIdentity)
	}
	identity, err := s.verifier.VerifyToken(ctx, request.SubjectToken, request.SourceAudience)
	if err != nil {
		return IssuedToken{}, err
	}
	now := s.now()
	if err := identity.Validate(request.SourceAudience, now); err != nil {
		return IssuedToken{}, err
	}
	if request.Actor.Type != authn.PrincipalService || request.Actor.ID == "" || request.Actor.TenantID == "" || identity.Subject.TenantID == "" || request.Actor.TenantID != identity.Subject.TenantID {
		return IssuedToken{}, fmt.Errorf("%w: actor and subject must share a tenant", ErrInvalidTokenIdentity)
	}
	approval, err := s.validator.ValidateDelegation(ctx, request.Actor, identity.Subject, request.TargetAudience, request.Scopes)
	if err != nil {
		return IssuedToken{}, fmt.Errorf("%w: %v", ErrDelegationNotFound, err)
	}
	if approval.ExpiresAt.IsZero() || !now.Before(approval.ExpiresAt) {
		return IssuedToken{}, ErrDelegationExpired
	}
	scopes, err := restrictedScopes(request.Scopes, identity.Scopes, approval.Scopes)
	if err != nil {
		return IssuedToken{}, err
	}
	sourceRemaining := identity.ExpiresAt.Sub(now)
	delegationRemaining := approval.ExpiresAt.Sub(now)
	layers := append([]lifetime.Policy(nil), s.policies...)
	layers = append(layers, lifetime.Policy{AccessTokenTTL: durationPointer(sourceRemaining)}, lifetime.Policy{AccessTokenTTL: durationPointer(delegationRemaining)})
	policy, err := s.resolver.Resolve(layers...)
	if err != nil {
		return IssuedToken{}, err
	}
	if policy.AccessTokenTTL <= 0 {
		return IssuedToken{}, ErrTokenIssuance
	}
	actor := request.Actor
	issuedIdentity := TokenIdentity{
		Subject:                 identity.Subject,
		ClientID:                identity.ClientID,
		Scopes:                  scopes,
		Audience:                []string{request.TargetAudience},
		ExpiresAt:               now.Add(policy.AccessTokenTTL),
		DelegationID:            approval.ID,
		AuthenticatedAt:         identity.AuthenticatedAt,
		AuthenticationMethods:   append([]string(nil), identity.AuthenticationMethods...),
		AuthenticationAssurance: identity.AuthenticationAssurance,
	}
	issuedIdentity.Subject.Actor = &actor
	issued, err := s.issuer.IssueToken(ctx, TokenIssueRequest{Identity: issuedIdentity, TTL: policy.AccessTokenTTL})
	if err != nil {
		return IssuedToken{}, fmt.Errorf("%w: %v", ErrTokenIssuance, err)
	}
	issued.Identity, err = mergeIssuedIdentity(issuedIdentity, issued.Identity)
	if err != nil {
		return IssuedToken{}, err
	}
	return issued, nil
}

func restrictedScopes(requested, source, delegated []string) ([]string, error) {
	sourceSet := stringSet(source)
	delegatedSet := stringSet(delegated)
	if len(requested) == 0 {
		for scope := range sourceSet {
			if _, ok := delegatedSet[scope]; !ok {
				delete(sourceSet, scope)
			}
		}
		return sortedSet(sourceSet), nil
	}
	result := make(map[string]struct{}, len(requested))
	for _, scope := range requested {
		if _, ok := sourceSet[scope]; !ok {
			return nil, fmt.Errorf("%w: source token does not grant %s", ErrDelegationScopeExceeded, scope)
		}
		if _, ok := delegatedSet[scope]; !ok {
			return nil, fmt.Errorf("%w: delegation does not grant %s", ErrDelegationScopeExceeded, scope)
		}
		result[scope] = struct{}{}
	}
	return sortedSet(result), nil
}

func stringSet(values []string) map[string]struct{} {
	result := make(map[string]struct{}, len(values))
	for _, value := range values {
		if value != "" {
			result[value] = struct{}{}
		}
	}
	return result
}

func sortedSet(values map[string]struct{}) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func durationPointer(value time.Duration) *time.Duration { return &value }
