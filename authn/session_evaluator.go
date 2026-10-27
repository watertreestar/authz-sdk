package authn

import (
	"fmt"
	"time"

	"authz-sdk/authn/lifetime"
)

// SessionEvaluationInput contains values already loaded by the host-facing
// adapters. EvaluateSession performs no I/O and never executes its effects.
type SessionEvaluationInput struct {
	Session            Session
	Policy             lifetime.ResolvedPolicy
	Now                time.Time
	CurrentAuthVersion *int64
	ActiveSessions     *int
}

// EvaluateSession validates a session and returns the complete authentication
// context plus persistence intents for the host.
func EvaluateSession(input SessionEvaluationInput) (SecurityContext, error) {
	session := input.Session
	now := input.Now
	if now.IsZero() {
		now = time.Now()
	}
	security := sessionSecurityContext(session)
	if session.Revoked {
		return security, fmt.Errorf("%w: session revoked", ErrInvalidCredentials)
	}
	if session.ExpiresAt.IsZero() || !now.Before(session.ExpiresAt) {
		return security, ErrExpiredCredentials
	}
	if session.TenantID != "" && session.Principal.TenantID != session.TenantID {
		return security, fmt.Errorf("%w: session tenant does not match principal", ErrTenantBoundary)
	}
	policy := input.Policy
	if policy.MethodDisabled(string(MethodSession)) {
		return security, ErrMethodDisabled
	}
	if policy.RequireRecentAuth > 0 {
		if err := EvaluateStepUp(security, StepUpRequirementFromLifetime(policy), now); err != nil {
			return security, err
		}
	}
	if policy.SessionAbsoluteTTL > 0 {
		if session.CreatedAt.IsZero() {
			return security, fmt.Errorf("%w: session creation time is required", ErrAuthenticationUnavailable)
		}
		if !now.Before(session.CreatedAt.Add(policy.SessionAbsoluteTTL)) {
			return security, ErrExpiredCredentials
		}
	}
	if policy.SessionIdleTTL > 0 {
		lastSeen := session.LastSeenAt
		if lastSeen.IsZero() {
			lastSeen = session.CreatedAt
		}
		if lastSeen.IsZero() {
			return security, fmt.Errorf("%w: session activity time is required", ErrAuthenticationUnavailable)
		}
		if !now.Before(lastSeen.Add(policy.SessionIdleTTL)) {
			return security, ErrIdleExpired
		}
	}
	if session.AuthVersion != 0 {
		if input.CurrentAuthVersion == nil {
			return security, fmt.Errorf("%w: current auth version is required", ErrAuthenticationUnavailable)
		}
		if *input.CurrentAuthVersion != session.AuthVersion {
			return security, ErrStaleAuthVersion
		}
	}
	if policy.MaxActiveSessions > 0 {
		if input.ActiveSessions == nil {
			return security, fmt.Errorf("%w: active session count is required", ErrAuthenticationUnavailable)
		}
		if *input.ActiveSessions > policy.MaxActiveSessions {
			security.SessionEffects = append(security.SessionEffects, SessionEffect{
				Type: SessionEffectRevokeExcess, SessionID: session.ID,
				At: now, Count: *input.ActiveSessions - policy.MaxActiveSessions,
			})
			return security, ErrSessionLimitExceeded
		}
	}
	if policy.SlidingExpiration && policy.SessionIdleTTL > 0 {
		security.SessionEffects = append(security.SessionEffects, SessionEffect{Type: SessionEffectTouch, SessionID: session.ID, At: now})
	}
	return security, nil
}

func sessionSecurityContext(session Session) SecurityContext {
	methods := append([]AuthMethod(nil), session.Principal.Methods...)
	if len(methods) == 0 {
		methods = []AuthMethod{MethodSession}
	}
	evidence := make([]AuthenticationEvidence, 0, len(methods)+1)
	for _, method := range methods {
		evidence = append(evidence, AuthenticationEvidence{
			Method: method, Assurance: session.Principal.Assurance, AuthenticatedAt: session.AuthenticatedAt,
		})
	}
	evidence = append(evidence, AuthenticationEvidence{
		Method: MethodSession, Assurance: session.Principal.Assurance, AuthenticatedAt: session.AuthenticatedAt,
	})
	return SecurityContext{
		Principal: session.Principal.Clone(),
		Credential: CredentialContext{
			Kind: CredentialSession, AppID: session.AppID, SessionID: session.ID, DelegationID: session.DelegationID,
			ScopeBound: session.ScopeBound, Scopes: append([]string(nil), session.Scopes...),
			AudienceBound: session.AudienceBound, Audience: append([]string(nil), session.Audience...),
			ExpiresAt: session.ExpiresAt, Evidence: evidence,
		},
	}
}
