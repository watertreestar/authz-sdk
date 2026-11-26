package lifetime

import (
	"time"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

var ErrRememberMeDisabled = sdkerr.New(sdkerr.CodeAuthRememberMeDisabled, sdkerr.ClassPermissionDenied, "remember me is disabled")

// RememberMePolicy selects a fixed login duration below the resolved server
// ceilings. RememberedTTL == 0 disables remembered logins. It never changes
// access-token TTL, idle timeout, authentication freshness or assurance.
type RememberMePolicy struct {
	NormalTTL     time.Duration
	RememberedTTL time.Duration
}

// Resolve narrows session and refresh lifetimes. Configure base with the hard
// maximums, not NormalTTL; policy intersection cannot widen a server ceiling.
func (p RememberMePolicy) Resolve(base ResolvedPolicy, remember bool) (ResolvedPolicy, error) {
	if p.NormalTTL <= 0 || p.RememberedTTL < 0 || (p.RememberedTTL > 0 && p.RememberedTTL < p.NormalTTL) || base.SessionAbsoluteTTL <= 0 || base.RefreshTokenTTL <= 0 || base.MaxSessionTTL < 0 {
		return ResolvedPolicy{}, sdkerr.ErrInvalidConfiguration
	}
	ttl := p.NormalTTL
	if remember {
		if p.RememberedTTL == 0 {
			return ResolvedPolicy{}, ErrRememberMeDisabled
		}
		ttl = p.RememberedTTL
	}
	base.DisabledMethods = append([]string(nil), base.DisabledMethods...)
	base.SessionAbsoluteTTL = min(base.SessionAbsoluteTTL, ttl)
	if base.MaxSessionTTL > 0 {
		base.SessionAbsoluteTTL = min(base.SessionAbsoluteTTL, base.MaxSessionTTL)
	}
	base.RefreshTokenTTL = min(base.RefreshTokenTTL, base.SessionAbsoluteTTL)
	return base, nil
}
