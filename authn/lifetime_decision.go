package authn

import (
	"time"

	"github.com/watertreestar/authz-sdk/authn/lifetime"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

type CredentialLifetimeKind string

const (
	LifetimeSession      CredentialLifetimeKind = "session"
	LifetimeAccessToken  CredentialLifetimeKind = "access_token"
	LifetimeRefreshToken CredentialLifetimeKind = "refresh_token"
)

var ErrInvalidLifetimeDecision = sdkerr.New(sdkerr.CodeAuthInvalidPolicy, sdkerr.ClassFailedPrecondition, "invalid credential lifetime decision")

// LifetimeDecision is pure creation input for a Session or Token factory.
type LifetimeDecision struct {
	Kind         CredentialLifetimeKind
	ExpiresAt    time.Time
	StepUp       StepUpRequirement
	AllowRefresh bool
}

// StepUpRequirementFromLifetime makes RequireRecentAuth consumable by every
// authentication and credential-creation path.
func StepUpRequirementFromLifetime(policy lifetime.ResolvedPolicy) StepUpRequirement {
	return StepUpRequirement{MaximumAge: policy.RequireRecentAuth}
}

// ResolveLifetimeDecision caps a requested expiry with the effective policy
// and verifies recent authentication when configured. It performs no I/O.
func ResolveLifetimeDecision(policy lifetime.ResolvedPolicy, kind CredentialLifetimeKind, requestedExpiry time.Time, security SecurityContext, now time.Time) (LifetimeDecision, error) {
	if now.IsZero() {
		now = time.Now()
	}
	var ttl time.Duration
	switch kind {
	case LifetimeSession:
		ttl = policy.SessionAbsoluteTTL
	case LifetimeAccessToken:
		ttl = policy.AccessTokenTTL
	case LifetimeRefreshToken:
		if !policy.AllowRefresh {
			return LifetimeDecision{}, ErrInvalidLifetimeDecision
		}
		ttl = policy.RefreshTokenTTL
	default:
		return LifetimeDecision{}, ErrInvalidLifetimeDecision
	}
	if ttl <= 0 {
		return LifetimeDecision{}, ErrInvalidLifetimeDecision
	}
	expiresAt := now.Add(ttl)
	if !requestedExpiry.IsZero() && requestedExpiry.Before(expiresAt) {
		expiresAt = requestedExpiry
	}
	if !now.Before(expiresAt) {
		return LifetimeDecision{}, ErrInvalidLifetimeDecision
	}
	requirement := StepUpRequirementFromLifetime(policy)
	if requirement.MaximumAge > 0 {
		if err := EvaluateStepUp(security, requirement, now); err != nil {
			return LifetimeDecision{}, err
		}
	}
	return LifetimeDecision{Kind: kind, ExpiresAt: expiresAt, StepUp: requirement, AllowRefresh: policy.AllowRefresh}, nil
}
