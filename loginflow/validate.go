package loginflow

import (
	"math"

	"github.com/watertreestar/authz-sdk/authn/loginstate"
)

// ValidateLoginPlan checks a finalized login's mandatory aggregate/proof/group
// guard coverage. It does NOT replace host comparison with authoritative state,
// authorization or transaction-time deadline checks. Only SDK-generated plans
// may be submitted; this is not validation for a public client-writable API.
func ValidateLoginPlan(p Plan) error {
	if err := p.Metadata.Validate(); err != nil {
		return err
	}
	c := p.Changes
	if p.Touch != nil || p.Revocation != nil || c.AccountSecurity != nil || p.Metadata.Kind != loginstate.Login || c.Sessions == nil || c.Refresh == nil || c.Tokens == nil || (c.OAuth == nil && len(c.LoginProofs) != 1) || (c.OAuth != nil && len(c.LoginProofs) != 0) || len(c.AdmissionGroups) == 0 || len(p.Metadata.ReadGuards) != 1 || len(p.AuditEvents) == 0 {
		return loginstate.ErrStateInvalid
	}
	guard := func(kind loginstate.AggregateKind, id string) (loginstate.VersionGuard, bool) {
		for _, g := range p.Metadata.ExpectedVersions {
			if g.Kind == kind && g.ID == id {
				return g, true
			}
		}
		return loginstate.VersionGuard{}, false
	}
	b := p.Metadata.ReadGuards[0].Binding
	for _, key := range []struct {
		kind loginstate.AggregateKind
		id   string
	}{{loginstate.AccountSecurity, AccountGuardID}, {loginstate.ClientPolicy, ClientPolicyGuardID(b.AppID, b.ClientID)}, {loginstate.SessionAggregate, SessionsGuardID}, {loginstate.FamilyAggregate, FamiliesGuardID}, {loginstate.TokenAggregate, TokensGuardID}} {
		g, ok := guard(key.kind, key.id)
		if !ok {
			return loginstate.ErrStateInvalid
		}
		if (key.kind == loginstate.AccountSecurity || key.kind == loginstate.ClientPolicy) && !g.Exists {
			return loginstate.ErrStateInvalid
		}
	}
	for _, pair := range []struct {
		kind loginstate.AggregateKind
		id   string
		next uint64
	}{{loginstate.SessionAggregate, SessionsGuardID, c.Sessions.Version}, {loginstate.FamilyAggregate, FamiliesGuardID, c.Refresh.Version}, {loginstate.TokenAggregate, TokensGuardID, c.Tokens.Version}} {
		g, _ := guard(pair.kind, pair.id)
		if pair.next <= g.Version {
			return loginstate.ErrStateInvalid
		}
	}
	if c.OAuth == nil {
		proof := c.LoginProofs[0]
		g, ok := guard(loginstate.AuthorizationProof, proof.ID)
		if !ok || !g.Exists || g.Version == math.MaxUint64 || proof.Version != g.Version+1 || !proof.Consumed || proof.Scope != p.Metadata.Scope || proof.AppID != b.AppID || proof.ClientID != b.ClientID || proof.AuthVersion != b.AuthVersion {
			return loginstate.ErrStateInvalid
		}
	} else {
		g, ok := guard(loginstate.OAuthAggregate, OAuthGuardID)
		if !ok || g.Version == math.MaxUint64 || c.OAuth.Version != g.Version+1 {
			return loginstate.ErrStateInvalid
		}
		for _, g := range p.Metadata.ExpectedVersions {
			if g.Kind == loginstate.AuthorizationProof {
				return loginstate.ErrStateInvalid
			}
		}
	}
	seen := map[string]bool{}
	for _, group := range c.AdmissionGroups {
		g, ok := guard(loginstate.AdmissionGroup, group.ID)
		if !ok || g.Version == math.MaxUint64 || group.Version != g.Version+1 || seen[group.ID] {
			return loginstate.ErrStateInvalid
		}
		seen[group.ID] = true
	}
	for _, g := range p.Metadata.ExpectedVersions {
		if g.Kind == loginstate.AdmissionGroup && !seen[g.ID] {
			return loginstate.ErrStateInvalid
		}
	}
	matches := 0
	for _, r := range c.SessionRoots {
		if r.Binding == b && !r.Revoked && r.Version == 1 {
			if (c.OAuth == nil && r.RememberMe != c.LoginProofs[0].RememberMe) || (c.OAuth != nil && r.RememberMe) {
				return loginstate.ErrStateInvalid
			}
			matches++
		}
	}
	if matches != 1 {
		return loginstate.ErrStateInvalid
	}
	matches = 0
	for _, r := range c.FamilyRoots {
		if r.Binding == b && !r.Revoked && r.Version == 1 {
			matches++
		}
	}
	if matches != 1 {
		return loginstate.ErrStateInvalid
	}
	access, refresh := 0, 0
	for _, r := range c.Tokens.Tokens {
		if r.SessionID == b.SessionID && r.FamilyID == b.FamilyID && !r.Revoked {
			switch r.Kind {
			case "access_token":
				access++
			case "refresh_token":
				refresh++
			}
		}
	}
	if access != 1 || refresh != 1 {
		return loginstate.ErrStateInvalid
	}
	for _, e := range p.AuditEvents {
		if !e.Valid() || e.TenantID != b.TenantID {
			return loginstate.ErrStateInvalid
		}
	}
	return nil
}
