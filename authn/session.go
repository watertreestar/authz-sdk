package authn

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/authn/lifetime"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

const CredentialSession = "session"

// Session is the normalized state returned by a SessionStore.
type Session struct {
	ID                   string
	ParentSessionID      string
	DelegationID         string
	Principal            Principal
	Evidence             []AuthenticationEvidence
	TenantID             string
	AppID                string
	Kind                 string
	CreatedAt            time.Time
	LastSeenAt           time.Time
	AuthenticatedAt      time.Time
	ExpiresAt            time.Time
	AuthVersion          int64
	Revoked              bool
	ScopeUnrestricted    bool
	Scopes               []string
	AudienceUnrestricted bool
	Audience             []string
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
		return nil, sdkerr.ErrInvalidConfiguration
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
	now := a.now()

	var policy lifetime.ResolvedPolicy
	if provider, ok := a.store.(SessionPolicyProvider); ok {
		policy, err = provider.ResolveSessionPolicy(ctx, session)
		if err != nil {
			return Rejected(fmt.Errorf("%w: resolve session policy: %v", ErrAuthenticationUnavailable, err))
		}
	}
	input := SessionEvaluationInput{Session: session, Policy: policy, Now: now}
	if session.AuthVersion != 0 {
		versions, ok := a.store.(SessionVersionProvider)
		if !ok {
			return Rejected(fmt.Errorf("%w: session auth version provider is required", ErrAuthenticationUnavailable))
		}
		current, versionErr := versions.CurrentAuthVersion(ctx, session.Principal)
		if versionErr != nil {
			return Rejected(fmt.Errorf("%w: current auth version: %v", ErrAuthenticationUnavailable, versionErr))
		}
		input.CurrentAuthVersion = &current
	}
	if policy.MaxActiveSessions > 0 {
		counter, ok := a.store.(SessionCounter)
		if !ok {
			return Rejected(fmt.Errorf("%w: session counter is required", ErrAuthenticationUnavailable))
		}
		count, countErr := counter.CountActiveSessions(ctx, session.Principal, session.AppID, session.Kind)
		if countErr != nil {
			return Rejected(fmt.Errorf("%w: count active sessions: %v", ErrAuthenticationUnavailable, countErr))
		}
		input.ActiveSessions = &count
	}
	security, err := EvaluateSession(input)
	if err != nil {
		return RejectedContext(err, security)
	}
	return AuthenticatedContext(security)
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
