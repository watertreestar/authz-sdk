package loginflow

import (
	"github.com/watertreestar/authz-sdk/authn/loginstate"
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
	if p.Touch != nil || intent == nil || intent.Target != p.Metadata.Scope || intent.Kind != p.Metadata.Kind || intent.Actor.Validate() != nil || intent.Actor.Issuer != intent.Target.Issuer || intent.Actor.TenantID != intent.Target.TenantID || !canonicalID(intent.Reason) || !canonicalID(intent.AuthorityID) || !p.Metadata.CreatedAt.Before(intent.AuthorityExpiresAt) || c.Sessions == nil || c.Refresh == nil || c.Tokens == nil || c.OAuth != nil || len(c.LoginProofs) != 0 {
		return loginstate.ErrStateInvalid
	}
	hasKeep := intent.Kind == loginstate.RevokeOthers || intent.Kind == loginstate.RevokeAllOthers
	if !hasKeep && (intent.KeepSessionID != "" || len(p.Metadata.ReadGuards) != 0) {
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
	case loginstate.RevokeApp:
		if !canonicalID(intent.AppID) || intent.SessionID != "" || intent.PlatformClass != "" || intent.Freeze {
			return loginstate.ErrStateInvalid
		}
	case loginstate.RevokeSubject:
		if intent.AppID != "" || intent.SessionID != "" || intent.PlatformClass != "" {
			return loginstate.ErrStateInvalid
		}
	case loginstate.RevokeOthers, loginstate.RevokeAllOthers:
		if !canonicalID(intent.AppID) || !canonicalID(intent.KeepSessionID) || intent.SessionID != "" || intent.PlatformClass != "" || intent.Freeze || len(p.Metadata.ReadGuards) != 1 {
			return loginstate.ErrStateInvalid
		}
		b := p.Metadata.ReadGuards[0].Binding
		if b.AppID != intent.AppID || b.SessionID != intent.KeepSessionID {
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
		case loginstate.ClientPolicy:
			if !hasKeep || !g.Exists || g.ID != ClientPolicyGuardID(intent.AppID, p.Metadata.ReadGuards[0].Binding.ClientID) {
				return loginstate.ErrStateInvalid
			}
			guards[g.Kind] = g
		default:
			return loginstate.ErrStateInvalid
		}
	}
	if hasKeep {
		if _, ok := guards[loginstate.ClientPolicy]; !ok {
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
	kept := false
	var keptRoot loginstate.SessionRoot
	for _, r := range c.SessionRoots {
		if r.Validate() != nil || r.Binding.Scope() != intent.Target {
			return loginstate.ErrStateInvalid
		}
		if hasKeep && r.Binding == p.Metadata.ReadGuards[0].Binding && !r.Revoked {
			if kept || p.Metadata.ReadGuards[0].NotAfter.After(r.ExpiresAt) || p.Metadata.ReadGuards[0].NotAfter.After(r.AbsoluteExpiresAt) {
				return loginstate.ErrStateInvalid
			}
			kept = true
			keptRoot = r
		}
		if selectsSession(*intent, r) {
			if !r.Revoked {
				return loginstate.ErrStateInvalid
			}
			selected[r.Binding.SessionID] = true
		}
	}
	if hasKeep && !kept {
		return loginstate.ErrStateInvalid
	}
	if intent.Kind == loginstate.RevokeSession && !selected[intent.SessionID] {
		return loginstate.ErrStateInvalid
	}
	keptFamily := false
	for _, r := range c.FamilyRoots {
		if r.Validate() != nil || r.Binding.Scope() != intent.Target || selected[r.Binding.SessionID] && !r.Revoked {
			return loginstate.ErrStateInvalid
		}
		if kept && r.Binding == keptRoot.Binding {
			if keptFamily || r.Revoked || keptRoot.MatchFamily(r) != nil || p.Metadata.ReadGuards[0].NotAfter.After(r.ExpiresAt) {
				return loginstate.ErrStateInvalid
			}
			keptFamily = true
		}
	}
	if kept && !keptFamily {
		return loginstate.ErrStateInvalid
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
	prevOutboxSession := ""
	for _, o := range p.OutboxEvents {
		if !canonicalID(o.ID) || o.OperationID != p.Metadata.OperationID || o.Scope != intent.Target || !canonicalID(o.SessionID) || !selected[o.SessionID] || o.Kind != "session.revoked" {
			return loginstate.ErrStateInvalid
		}
		if prevOutboxSession != "" && o.SessionID <= prevOutboxSession {
			return loginstate.ErrStateInvalid
		}
		prevOutboxSession = o.SessionID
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
