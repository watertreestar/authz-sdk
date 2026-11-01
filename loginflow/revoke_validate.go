package loginflow

import (
	"authz-sdk/authn/loginstate"
	"math"
)

// ValidateRevokePlan checks structural scope and guard coverage. Host still
// revalidates authority and current facts in the SAME transaction as changes.
func ValidateRevokePlan(p Plan) error {
	if err := p.Metadata.Validate(); err != nil {
		return err
	}
	intent := p.Revocation
	c := p.Changes
	if p.Touch != nil || intent == nil || intent.Target != p.Metadata.Scope || intent.Kind != p.Metadata.Kind || intent.Actor.Validate() != nil || intent.Actor.Issuer != intent.Target.Issuer || intent.Actor.TenantID != intent.Target.TenantID || !canonicalID(intent.Reason) || !canonicalID(intent.AuthorityID) || !p.Metadata.CreatedAt.Before(intent.AuthorityExpiresAt) || c.Sessions == nil || c.Refresh == nil || c.Tokens == nil || c.OAuth != nil || len(c.LoginProofs) != 0 || len(p.Metadata.ReadGuards) != 0 {
		return loginstate.ErrStateInvalid
	}
	switch intent.Kind {
	case loginstate.RevokeSession:
		if !canonicalID(intent.AppID) || !canonicalID(intent.SessionID) || intent.PlatformClass != "" || intent.Freeze {
			return loginstate.ErrStateInvalid
		}
	case loginstate.RevokeGroup:
		if !canonicalID(intent.AppID) || !canonicalID(intent.PlatformClass) || intent.SessionID != "" || intent.Freeze {
			return loginstate.ErrStateInvalid
		}
	case loginstate.RevokeSubject:
		if intent.AppID != "" || intent.SessionID != "" || intent.PlatformClass != "" {
			return loginstate.ErrStateInvalid
		}
	default:
		return loginstate.ErrStateInvalid
	}
	guards := map[loginstate.AggregateKind]loginstate.VersionGuard{}
	for _, g := range p.Metadata.ExpectedVersions {
		switch g.Kind {
		case loginstate.AccountSecurity:
			if g.ID != AccountGuardID || !g.Exists {
				return loginstate.ErrStateInvalid
			}
			guards[g.Kind] = g
		case loginstate.SessionAggregate:
			if g.ID != SessionsGuardID {
				return loginstate.ErrStateInvalid
			}
			guards[g.Kind] = g
		case loginstate.FamilyAggregate:
			if g.ID != FamiliesGuardID {
				return loginstate.ErrStateInvalid
			}
			guards[g.Kind] = g
		case loginstate.TokenAggregate:
			if g.ID != TokensGuardID {
				return loginstate.ErrStateInvalid
			}
			guards[g.Kind] = g
		case loginstate.RevocationAuthority:
			if g.ID != intent.AuthorityID || !g.Exists {
				return loginstate.ErrStateInvalid
			}
			guards[g.Kind] = g
		case loginstate.AdmissionGroup:
		default:
			return loginstate.ErrStateInvalid
		}
	}
	for _, kind := range []loginstate.AggregateKind{loginstate.AccountSecurity, loginstate.SessionAggregate, loginstate.FamilyAggregate, loginstate.TokenAggregate, loginstate.RevocationAuthority} {
		if _, ok := guards[kind]; !ok {
			return loginstate.ErrStateInvalid
		}
	}
	if c.Sessions.Version < guards[loginstate.SessionAggregate].Version || c.Refresh.Version < guards[loginstate.FamilyAggregate].Version || c.Tokens.Version < guards[loginstate.TokenAggregate].Version {
		return loginstate.ErrStateInvalid
	}
	if intent.Kind == loginstate.RevokeSubject {
		a := c.AccountSecurity
		g := guards[loginstate.AccountSecurity]
		if a == nil || a.Scope != intent.Target || g.Version == math.MaxUint64 || a.Version != g.Version+1 || a.AuthVersion == 0 || (intent.Freeze && a.Enabled) {
			return loginstate.ErrStateInvalid
		}
	} else if c.AccountSecurity != nil {
		return loginstate.ErrStateInvalid
	}
	selected := map[string]bool{}
	for _, r := range c.SessionRoots {
		if r.Validate() != nil || r.Binding.Scope() != intent.Target {
			return loginstate.ErrStateInvalid
		}
		matches := intent.Kind == loginstate.RevokeSubject || (r.Binding.AppID == intent.AppID && ((intent.Kind == loginstate.RevokeSession && r.Binding.SessionID == intent.SessionID) || (intent.Kind == loginstate.RevokeGroup && r.PlatformClass == intent.PlatformClass)))
		if matches {
			if !r.Revoked {
				return loginstate.ErrStateInvalid
			}
			selected[r.Binding.SessionID] = true
		}
	}
	if intent.Kind == loginstate.RevokeSession && !selected[intent.SessionID] {
		return loginstate.ErrStateInvalid
	}
	for _, r := range c.FamilyRoots {
		if r.Validate() != nil || r.Binding.Scope() != intent.Target || selected[r.Binding.SessionID] && !r.Revoked {
			return loginstate.ErrStateInvalid
		}
	}
	for _, r := range c.Tokens.Tokens {
		if r.Issuer != intent.Target.Issuer || r.TenantID != intent.Target.TenantID || r.AccountID != intent.Target.SubjectID || selected[r.SessionID] && !r.Revoked {
			return loginstate.ErrStateInvalid
		}
	}
	for _, e := range p.AuditEvents {
		if !e.Valid() || e.TenantID != intent.Target.TenantID {
			return loginstate.ErrStateInvalid
		}
	}
	seen := map[string]bool{}
	for _, group := range c.AdmissionGroups {
		found := false
		for _, g := range p.Metadata.ExpectedVersions {
			if g.Kind == loginstate.AdmissionGroup && g.ID == group.ID && g.Version != math.MaxUint64 && group.Version == g.Version+1 {
				found = true
			}
		}
		if !found || seen[group.ID] {
			return loginstate.ErrStateInvalid
		}
		seen[group.ID] = true
	}
	return nil
}
