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

// SessionToucher records successful activity for sliding expiration.
type SessionToucher interface {
	TouchSession(ctx context.Context, sessionID string, seenAt time.Time) error
}

// SessionLimiter counts sessions and revokes the oldest excess sessions.
type SessionLimiter interface {
	CountActiveSessions(ctx context.Context, principal Principal, appID, kind string) (int, error)
	RevokeOldestSessions(ctx context.Context, principal Principal, appID, kind, excludeSessionID string, count int) error
}
