package lifetime

import (
	"fmt"
	"sort"
	"time"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

// Resolver intersects platform, tenant, application, method, subject, risk,
// and delegation layers using the strictest configured value.
type Resolver struct{}

func (Resolver) Resolve(layers ...Policy) (ResolvedPolicy, error) {
	var result ResolvedPolicy
	var allowRefresh, sliding *bool
	disabled := map[string]struct{}{}
	for index, layer := range layers {
		if err := validatePolicy(layer); err != nil {
			return ResolvedPolicy{}, fmt.Errorf("lifetime layer %d: %w", index, err)
		}
		result.SessionAbsoluteTTL = minDuration(result.SessionAbsoluteTTL, layer.SessionAbsoluteTTL)
		result.SessionIdleTTL = minDuration(result.SessionIdleTTL, layer.SessionIdleTTL)
		result.TouchInterval = minDuration(result.TouchInterval, layer.TouchInterval)
		result.AccessTokenTTL = minDuration(result.AccessTokenTTL, layer.AccessTokenTTL)
		result.RefreshTokenTTL = minDuration(result.RefreshTokenTTL, layer.RefreshTokenTTL)
		result.MaxSessionTTL = minDuration(result.MaxSessionTTL, layer.MaxSessionTTL)
		result.MaxAccessTokenTTL = minDuration(result.MaxAccessTokenTTL, layer.MaxAccessTokenTTL)
		result.RequireRecentAuth = minDuration(result.RequireRecentAuth, layer.RequireRecentAuth)
		result.MaxActiveSessions = minInt(result.MaxActiveSessions, layer.MaxActiveSessions)
		allowRefresh = intersectBool(allowRefresh, layer.AllowRefresh)
		sliding = intersectBool(sliding, layer.SlidingExpiration)
		for _, method := range layer.DisabledMethods {
			if method != "" {
				disabled[method] = struct{}{}
			}
		}
	}
	if result.MaxSessionTTL > 0 {
		result.SessionAbsoluteTTL = minConcrete(result.SessionAbsoluteTTL, result.MaxSessionTTL)
	}
	if result.MaxAccessTokenTTL > 0 {
		result.AccessTokenTTL = minConcrete(result.AccessTokenTTL, result.MaxAccessTokenTTL)
	}
	if allowRefresh != nil {
		result.AllowRefresh = *allowRefresh
	}
	if sliding != nil {
		result.SlidingExpiration = *sliding
	}
	if !result.AllowRefresh {
		result.RefreshTokenTTL = 0
	}
	for method := range disabled {
		result.DisabledMethods = append(result.DisabledMethods, method)
	}
	sort.Strings(result.DisabledMethods)
	return result, nil
}

func validatePolicy(policy Policy) error {
	for name, value := range map[string]*time.Duration{
		"session absolute ttl": policy.SessionAbsoluteTTL,
		"session idle ttl":     policy.SessionIdleTTL,
		"touch interval":       policy.TouchInterval,
		"access token ttl":     policy.AccessTokenTTL,
		"refresh token ttl":    policy.RefreshTokenTTL,
		"max session ttl":      policy.MaxSessionTTL,
		"max access token ttl": policy.MaxAccessTokenTTL,
		"require recent auth":  policy.RequireRecentAuth,
	} {
		if value != nil && *value <= 0 {
			return fmt.Errorf("%w: %s must be positive", sdkerr.ErrInvalidArgument, name)
		}
	}
	if policy.MaxActiveSessions != nil && *policy.MaxActiveSessions <= 0 {
		return fmt.Errorf("%w: max active sessions must be positive", sdkerr.ErrInvalidArgument)
	}
	return nil
}

func minDuration(current time.Duration, candidate *time.Duration) time.Duration {
	if candidate == nil {
		return current
	}
	return minConcrete(current, *candidate)
}

func minConcrete(current, candidate time.Duration) time.Duration {
	if current == 0 || candidate < current {
		return candidate
	}
	return current
}

func minInt(current int, candidate *int) int {
	if candidate == nil {
		return current
	}
	if current == 0 || *candidate < current {
		return *candidate
	}
	return current
}

func intersectBool(current, candidate *bool) *bool {
	if candidate == nil {
		return current
	}
	value := *candidate
	if current != nil {
		value = *current && value
	}
	return &value
}
