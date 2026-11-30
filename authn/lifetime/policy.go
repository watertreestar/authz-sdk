package lifetime

import "time"

// Policy is one inheritable credential-lifetime layer. Nil fields inherit.
type Policy struct {
	SessionAbsoluteTTL *time.Duration
	SessionIdleTTL     *time.Duration
	TouchInterval      *time.Duration
	AccessTokenTTL     *time.Duration
	RefreshTokenTTL    *time.Duration
	MaxSessionTTL      *time.Duration
	MaxAccessTokenTTL  *time.Duration
	RequireRecentAuth  *time.Duration
	MaxActiveSessions  *int
	AllowRefresh       *bool
	SlidingExpiration  *bool
	DisabledMethods    []string
}

// ResolvedPolicy is the strict intersection of all configured layers.
type ResolvedPolicy struct {
	SessionAbsoluteTTL time.Duration
	SessionIdleTTL     time.Duration
	TouchInterval      time.Duration
	AccessTokenTTL     time.Duration
	RefreshTokenTTL    time.Duration
	MaxSessionTTL      time.Duration
	MaxAccessTokenTTL  time.Duration
	RequireRecentAuth  time.Duration
	MaxActiveSessions  int
	AllowRefresh       bool
	SlidingExpiration  bool
	DisabledMethods    []string
}

func (p ResolvedPolicy) MethodDisabled(method string) bool {
	for _, disabled := range p.DisabledMethods {
		if disabled == method {
			return true
		}
	}
	return false
}
