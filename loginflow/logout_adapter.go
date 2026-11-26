package loginflow

import (
	"context"
	"time"

	"github.com/watertreestar/authz-sdk/logout"
	"github.com/watertreestar/authz-sdk/oidc"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

// LocalLogoutAdapter implements oidc.LogoutCommitter for the exact local
// session+token effect pair. It rejects broad, mixed or external effects instead
// of silently treating them as a narrower successful logout. Snapshot/authority
// are host-resolved AFTER the hint's real verification; not request JSON.
// Recreate the adapter from current facts on a definitive conflict, not unknown
// commit. Global/tenant scope uses explicit PlanRevokeSubject, not this adapter.
type LocalLogoutAdapter struct {
	Snapshot  LoginSnapshot
	Authority RevocationAuthority
	Request   RevokeRequest
	Clock     func() time.Time
	Committer Committer
}

var _ oidc.LogoutCommitter = (*LocalLogoutAdapter)(nil)

func (a *LocalLogoutAdapter) CommitLogout(ctx context.Context, result logout.Result) error {
	if a == nil || a.Clock == nil || a.Committer == nil {
		return sdkerr.ErrInvalidConfiguration
	}
	if !result.Complete || len(result.Effects) != 2 {
		return logout.ErrInvalid
	}
	first, second := result.Effects[0], result.Effects[1]
	if first.Type != logout.EffectRevokeSession || second.Type != logout.EffectRevokeTokens {
		return logout.ErrInvalid
	}
	if first.TenantID != a.Snapshot.Scope.TenantID || first.AccountID != a.Snapshot.Scope.SubjectID || first.AppID == "" || first.SessionID == "" || second.TenantID != first.TenantID || second.AccountID != first.AccountID || second.AppID != first.AppID || second.SessionID != first.SessionID {
		return logout.ErrInvalid
	}
	for _, e := range result.Effects {
		if e.ProviderID != "" || e.BrokerSessionID != "" {
			return logout.ErrInvalid
		}
	}
	plan, err := PlanRevokeSession(a.Snapshot, RevokeSessionRequest{RevokeRequest: a.Request, AppID: first.AppID, SessionID: first.SessionID}, a.Authority, a.Clock())
	if err != nil {
		return err
	}
	return CommitRevocation(ctx, a.Committer, plan)
}
