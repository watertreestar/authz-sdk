package authn

import (
	"context"

	"github.com/watertreestar/authz-sdk/authn/lifetime"
)

// SessionPolicyProvider resolves the effective policy for a stored session.
type SessionPolicyProvider interface {
	ResolveSessionPolicy(ctx context.Context, session Session) (lifetime.ResolvedPolicy, error)
}

// SessionVersionProvider returns the subject's current authentication version.
type SessionVersionProvider interface {
	CurrentAuthVersion(ctx context.Context, principal Principal) (int64, error)
}

// SessionCounter supplies the read-only count needed by pure evaluation.
type SessionCounter interface {
	CountActiveSessions(ctx context.Context, principal Principal, appID, kind string) (int, error)
}
