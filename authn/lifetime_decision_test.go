package authn

import (
	"errors"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/authn/lifetime"
)

func TestResolveLifetimeDecisionAndRecentAuthentication(t *testing.T) {
	now := time.Date(2026, 10, 27, 10, 0, 0, 0, time.UTC)
	security := SecurityContext{Credential: CredentialContext{Evidence: []AuthenticationEvidence{{Method: MethodPassword, Assurance: 1, AuthenticatedAt: now.Add(-time.Minute)}}}}
	policy := lifetime.ResolvedPolicy{SessionAbsoluteTTL: time.Hour, RequireRecentAuth: 5 * time.Minute}
	decision, err := ResolveLifetimeDecision(policy, LifetimeSession, now.Add(30*time.Minute), security, now)
	if err != nil || !decision.ExpiresAt.Equal(now.Add(30*time.Minute)) || decision.StepUp.MaximumAge != 5*time.Minute {
		t.Fatalf("decision=%#v err=%v", decision, err)
	}
	security.Credential.Evidence[0].AuthenticatedAt = now.Add(-10 * time.Minute)
	if _, err := ResolveLifetimeDecision(policy, LifetimeSession, time.Time{}, security, now); !errors.Is(err, ErrStepUpRequired) {
		t.Fatalf("err=%v", err)
	}
	if _, err := ResolveLifetimeDecision(lifetime.ResolvedPolicy{}, LifetimeAccessToken, time.Time{}, security, now); !errors.Is(err, ErrInvalidLifetimeDecision) {
		t.Fatalf("err=%v", err)
	}
}
