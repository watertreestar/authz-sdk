package authn

import (
	"context"
	"time"

	"authz-sdk/authn/lifetime"
)

// SessionPolicyProvider resolves the effective policy for a stored session.
type SessionPolicyProvider interface {
	ResolveSessionPolicy(ctx context.Context, session Session) (lifetime.ResolvedPolicy, error)
}

// SessionVersionProvider returns the subject's current authentication version.
type SessionVersionProvider interface {
	CurrentAuthVersion(ctx context.Context, principal Principal) (int64, error)
}

// SessionToucher is retained for source compatibility. SDK evaluation never
// calls it and returns SessionEffectTouch instead.
// Deprecated: the host should commit SessionEffects returned by authentication.
type SessionToucher interface {
	TouchSession(ctx context.Context, sessionID string, seenAt time.Time) error
}

// SessionCounter supplies the read-only count needed by pure evaluation.
type SessionCounter interface {
	CountActiveSessions(ctx context.Context, principal Principal, appID, kind string) (int, error)
}

// SessionLimiter is retained for source compatibility. New SDK code only uses
// its read-only SessionCounter portion and never calls the write method.
// Deprecated: the host should commit SessionEffects returned by authentication.
type SessionLimiter interface {
	SessionCounter
	RevokeOldestSessions(ctx context.Context, principal Principal, appID, kind, excludeSessionID string, count int) error
}
