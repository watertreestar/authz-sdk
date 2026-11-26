package loginflow

import "github.com/watertreestar/authz-sdk/authn/loginstate"

func validatePairPlan(p Plan) error {
	if p.Metadata.Kind == loginstate.Touch {
		return ValidateTouchPlan(p)
	}
	if p.Revocation != nil {
		return ValidateRevokePlan(p)
	}
	if p.Metadata.Kind == loginstate.Login {
		return ValidateLoginPlan(p)
	}
	return ValidateRefreshPlan(p)
}

// ValidateRefreshPlan enforces structural guard coverage, not host authorization
// or equality with current facts. Only submit trusted planner output.
func ValidateRefreshPlan(p Plan) error {
	if err := p.Metadata.Validate(); err != nil {
		return err
	}
	c := p.Changes
	if p.Touch != nil || p.Revocation != nil || c.AccountSecurity != nil || p.Metadata.Kind != loginstate.Refresh || c.Sessions == nil || c.Refresh == nil || c.Tokens == nil || c.OAuth != nil || len(c.LoginProofs) != 0 || len(p.Metadata.ReadGuards) != 1 || len(p.AuditEvents) == 0 {
		return loginstate.ErrStateInvalid
	}
	b := p.Metadata.ReadGuards[0].Binding
	required := map[loginstate.AggregateKind]string{loginstate.AccountSecurity: AccountGuardID, loginstate.ClientPolicy: ClientPolicyGuardID(b.AppID, b.ClientID), loginstate.SessionAggregate: SessionsGuardID, loginstate.FamilyAggregate: FamiliesGuardID, loginstate.TokenAggregate: TokensGuardID}
	for kind, id := range required {
		found := false
		for _, g := range p.Metadata.ExpectedVersions {
			if g.Kind == kind && g.ID == id && g.Exists {
				found = true
			}
		}
		if !found {
			return loginstate.ErrStateInvalid
		}
	}
	for _, g := range p.Metadata.ExpectedVersions {
		switch g.Kind {
		case loginstate.SessionAggregate:
			if c.Sessions.Version < g.Version {
				return loginstate.ErrStateInvalid
			}
		case loginstate.FamilyAggregate:
			if c.Refresh.Version <= g.Version {
				return loginstate.ErrStateInvalid
			}
		case loginstate.TokenAggregate:
			if c.Tokens.Version <= g.Version {
				return loginstate.ErrStateInvalid
			}
		case loginstate.AuthorizationProof:
			return loginstate.ErrStateInvalid
		}
	}
	seenGroups := map[string]bool{}
	for _, group := range c.AdmissionGroups {
		if seenGroups[group.ID] {
			return loginstate.ErrStateInvalid
		}
		seenGroups[group.ID] = true
		found := false
		for _, g := range p.Metadata.ExpectedVersions {
			if g.Kind == loginstate.AdmissionGroup && g.ID == group.ID && g.Version != ^uint64(0) && group.Version == g.Version+1 {
				found = true
			}
		}
		if !found {
			return loginstate.ErrStateInvalid
		}
	}
	for _, g := range p.Metadata.ExpectedVersions {
		if g.Kind == loginstate.AdmissionGroup && !seenGroups[g.ID] {
			return loginstate.ErrStateInvalid
		}
	}
	rootFound, familyFound := false, false
	revoked := false
	for _, r := range c.SessionRoots {
		if r.Binding == b {
			rootFound = true
			revoked = r.Revoked
		}
	}
	for _, r := range c.FamilyRoots {
		if r.Binding == b {
			familyFound = true
			if r.Revoked != revoked {
				return loginstate.ErrStateInvalid
			}
		}
	}
	if !rootFound || !familyFound {
		return loginstate.ErrStateInvalid
	}
	for _, e := range p.AuditEvents {
		if !e.Valid() || e.TenantID != b.TenantID {
			return loginstate.ErrStateInvalid
		}
	}
	if revoked {
		for _, t := range c.Tokens.Tokens {
			if t.SessionID == b.SessionID && !t.Revoked {
				return loginstate.ErrStateInvalid
			}
		}
	}
	return nil
}
