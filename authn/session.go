package authn

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"authz-sdk/authn/lifetime"
)

const CredentialSession = "session"

// Session is the normalized state returned by a SessionStore.
type Session struct {
	ID              string
	Principal       Principal
	TenantID        string
	AppID           string
	Kind            string
	CreatedAt       time.Time
	LastSeenAt      time.Time
	AuthenticatedAt time.Time
	ExpiresAt       time.Time
	AuthVersion     int64
	Revoked         bool
}

// SessionStore resolves opaque session identifiers. Implementations must be safe
// for concurrent use by request handlers.
type SessionStore interface {
	GetSession(ctx context.Context, id string) (Session, error)
}

// SessionAuthenticator authenticates opaque server-side sessions.
type SessionAuthenticator struct {
	store SessionStore
	now   func() time.Time
}

// SessionOption customizes a SessionAuthenticator.
type SessionOption func(*SessionAuthenticator)

// WithSessionClock overrides the clock, primarily for deterministic tests.
func WithSessionClock(now func() time.Time) SessionOption {
	return func(authenticator *SessionAuthenticator) {
		if now != nil {
			authenticator.now = now
		}
	}
}

func NewSessionAuthenticator(store SessionStore, options ...SessionOption) (*SessionAuthenticator, error) {
	if store == nil {
		return nil, errors.New("session store is required")
	}
	authenticator := &SessionAuthenticator{store: store, now: time.Now}
	for _, option := range options {
		if option != nil {
			option(authenticator)
		}
	}
	return authenticator, nil
}

func (a *SessionAuthenticator) Name() string       { return "session" }
func (a *SessionAuthenticator) Method() AuthMethod { return MethodSession }

func (a *SessionAuthenticator) Authenticate(ctx context.Context, req AuthRequest) AuthResult {
	credential, result := singleCredential(req.Credentials, CredentialSession)
	if result.Status != AuthAuthenticated {
		return result
	}

	sessionID := strings.TrimSpace(credential.Value)
	if sessionID == "" {
		return Rejected(fmt.Errorf("%w: empty session id", ErrInvalidCredentials))
	}

	session, err := a.store.GetSession(ctx, sessionID)
	if err != nil {
		if errors.Is(err, ErrSessionNotFound) {
			return Rejected(fmt.Errorf("%w: session not found", ErrInvalidCredentials))
		}
		return Rejected(fmt.Errorf("%w: session lookup: %v", ErrAuthenticationUnavailable, err))
	}
	if session.ID != "" && session.ID != sessionID {
		return Rejected(fmt.Errorf("%w: session id mismatch", ErrInvalidCredentials))
	}
	if session.Revoked {
		return Rejected(fmt.Errorf("%w: session revoked", ErrInvalidCredentials))
	}
	now := a.now()
	if session.ExpiresAt.IsZero() || !now.Before(session.ExpiresAt) {
		return Rejected(ErrExpiredCredentials)
	}
	if session.TenantID != "" && session.Principal.TenantID != session.TenantID {
		return Rejected(fmt.Errorf("%w: session tenant does not match principal", ErrTenantBoundary))
	}

	var policy lifetime.ResolvedPolicy
	if provider, ok := a.store.(SessionPolicyProvider); ok {
		policy, err = provider.ResolveSessionPolicy(ctx, session)
		if err != nil {
			return Rejected(fmt.Errorf("%w: resolve session policy: %v", ErrAuthenticationUnavailable, err))
		}
	}
	if policy.MethodDisabled(string(MethodSession)) {
		return Rejected(ErrMethodDisabled)
	}
	if policy.SessionAbsoluteTTL > 0 {
		if session.CreatedAt.IsZero() {
			return Rejected(fmt.Errorf("%w: session creation time is required", ErrAuthenticationUnavailable))
		}
		if !now.Before(session.CreatedAt.Add(policy.SessionAbsoluteTTL)) {
			return Rejected(ErrExpiredCredentials)
		}
	}
	if policy.SessionIdleTTL > 0 {
		lastSeen := session.LastSeenAt
		if lastSeen.IsZero() {
			lastSeen = session.CreatedAt
		}
		if lastSeen.IsZero() {
			return Rejected(fmt.Errorf("%w: session activity time is required", ErrAuthenticationUnavailable))
		}
		if !now.Before(lastSeen.Add(policy.SessionIdleTTL)) {
			return Rejected(ErrIdleExpired)
		}
	}
	if session.AuthVersion != 0 {
		versions, ok := a.store.(SessionVersionProvider)
		if !ok {
			return Rejected(fmt.Errorf("%w: session auth version provider is required", ErrAuthenticationUnavailable))
		}
		current, versionErr := versions.CurrentAuthVersion(ctx, session.Principal)
		if versionErr != nil {
			return Rejected(fmt.Errorf("%w: current auth version: %v", ErrAuthenticationUnavailable, versionErr))
		}
		if current != session.AuthVersion {
			return Rejected(ErrStaleAuthVersion)
		}
	}
	if policy.MaxActiveSessions > 0 {
		limiter, ok := a.store.(SessionLimiter)
		if !ok {
			return Rejected(fmt.Errorf("%w: session limiter is required", ErrAuthenticationUnavailable))
		}
		count, countErr := limiter.CountActiveSessions(ctx, session.Principal, session.AppID, session.Kind)
		if countErr != nil {
			return Rejected(fmt.Errorf("%w: count active sessions: %v", ErrAuthenticationUnavailable, countErr))
		}
		if count > policy.MaxActiveSessions {
			excess := count - policy.MaxActiveSessions
			if revokeErr := limiter.RevokeOldestSessions(ctx, session.Principal, session.AppID, session.Kind, session.ID, excess); revokeErr != nil {
				return Rejected(fmt.Errorf("%w: revoke excess sessions: %v", ErrAuthenticationUnavailable, revokeErr))
			}
			return Rejected(ErrSessionLimitExceeded)
		}
	}
	if policy.SlidingExpiration && policy.SessionIdleTTL > 0 {
		toucher, ok := a.store.(SessionToucher)
		if !ok {
			return Rejected(fmt.Errorf("%w: session toucher is required", ErrAuthenticationUnavailable))
		}
		if touchErr := toucher.TouchSession(ctx, session.ID, now); touchErr != nil {
			return Rejected(fmt.Errorf("%w: touch session: %v", ErrAuthenticationUnavailable, touchErr))
		}
	}

	return Authenticated(session.Principal.Clone(), MethodSession, session.Principal.Assurance)
}

func singleCredential(credentials []Credential, kind string) (Credential, AuthResult) {
	var found Credential
	count := 0
	for _, credential := range credentials {
		if credential.Kind != kind {
			continue
		}
		found = credential
		count++
	}
	switch count {
	case 0:
		return Credential{}, NotApplicable()
	case 1:
		return found, AuthResult{Status: AuthAuthenticated}
	default:
		return Credential{}, Rejected(fmt.Errorf("%w: multiple %s credentials", ErrCredentialConflict, kind))
	}
}
