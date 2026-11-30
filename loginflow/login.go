package loginflow

import (
	"context"
	"math"
	"slices"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/lifetime"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/authn/session"
	"github.com/watertreestar/authz-sdk/credential"
	"github.com/watertreestar/authz-sdk/credential/refresh"
)

// PlanLogin computes an uncommitted candidate. now must be trusted and aligned
// to JWT seconds, and the refresh machine clock must use the same instant.
// It never modifies the snapshot, consumes a durable proof or publishes tokens.
func PlanLogin(ctx context.Context, s LoginSnapshot, r LoginRequest, machine *refresh.Machine, now time.Time) (*LoginCandidate, error) {
	if machine == nil || now.IsZero() || !now.Equal(now.Truncate(time.Second)) || !canonicalID(r.SessionID) || !canonicalID(r.TokenID) || !canonicalID(r.ActorID) {
		return nil, loginstate.ErrStateInvalid
	}
	if err := validateLoginSnapshot(s, now); err != nil {
		return nil, err
	}
	proof := s.Proof
	if proof.Consumed || !now.Before(proof.ExpiresAt) {
		return nil, loginstate.ErrReauthenticationRequired
	}
	sec := s.Security
	if !sec.AccountEnabled || !sec.ClientEnabled || !sec.AppEnabled || !sec.UserSessionAllowed {
		return nil, loginstate.ErrSessionInactive
	}
	if proof.AuthVersion != sec.AuthVersion {
		return nil, loginstate.ErrVersionStale
	}
	policy := s.Policy.Lifetime
	if s.Policy.RememberMe != nil {
		var err error
		policy, err = s.Policy.RememberMe.Resolve(policy, proof.RememberMe)
		if err != nil {
			return nil, err
		}
	} else if proof.RememberMe {
		return nil, lifetime.ErrRememberMeDisabled
	}
	if policy.SessionAbsoluteTTL <= 0 || policy.SessionIdleTTL < 0 || policy.AccessTokenTTL <= 0 || policy.RefreshTokenTTL <= 0 || !policy.AllowRefresh || policy.AccessTokenTTL%time.Second != 0 || policy.RefreshTokenTTL%time.Second != 0 || policy.SessionAbsoluteTTL%time.Second != 0 {
		return nil, loginstate.ErrStateInvalid
	}
	if policy.MaxSessionTTL < 0 || policy.MaxAccessTokenTTL < 0 || policy.RequireRecentAuth < 0 || (policy.MaxSessionTTL > 0 && policy.SessionAbsoluteTTL > policy.MaxSessionTTL) || (policy.MaxAccessTokenTTL > 0 && policy.AccessTokenTTL > policy.MaxAccessTokenTTL) {
		return nil, loginstate.ErrStateInvalid
	}
	if policy.TouchInterval < 0 || (policy.SessionIdleTTL > 0 && policy.TouchInterval >= policy.SessionIdleTTL) {
		return nil, loginstate.ErrStateInvalid
	}
	for _, method := range proof.Methods {
		if policy.MethodDisabled(method) {
			return nil, authn.ErrMethodDisabled
		}
	}
	if policy.RequireRecentAuth > 0 && now.Sub(proof.AuthenticatedAt) > policy.RequireRecentAuth {
		return nil, authn.ErrStepUpRequired
	}
	legacy, err := loginstate.AuthVersionToLegacy(sec.AuthVersion)
	if err != nil {
		return nil, err
	}
	if policy.MaxActiveSessions < 0 {
		return nil, loginstate.ErrStateInvalid
	}
	if policy.MaxActiveSessions > 0 {
		covered := false
		for _, rule := range s.Policy.Rules {
			if len(rule.Platforms) == 0 && rule.Limit <= policy.MaxActiveSessions {
				covered = true
			}
		}
		if !covered {
			return nil, loginstate.ErrStateInvalid
		}
	}
	victims, err := PlanAdmission(s.SessionRoots, s.Scope, sec.AppID, proof.PlatformClass, s.Policy.Rules, now, policy.SessionIdleTTL)
	if err != nil {
		return nil, err
	}
	sessions := s.Sessions.Clone()
	families := s.Refresh.Clone()
	tokens := s.Tokens.Clone()
	roots := append([]loginstate.SessionRoot(nil), s.SessionRoots...)
	froots := append([]loginstate.FamilyRoot(nil), s.FamilyRoots...)
	events := []audit.Event{}
	sm := session.NewMachine(func() time.Time { return now })
	for _, id := range victims {
		if sessions.Version == math.MaxUint64 {
			return nil, loginstate.ErrStateInvalid
		}
		var ev []audit.Event
		sessions, ev, err = sm.Revoke(sessions, id, r.ActorID)
		if err != nil {
			return nil, err
		}
		events = append(events, ev...)
		for i := range roots {
			if roots[i].Binding.SessionID == id {
				if roots[i].Version == math.MaxUint64 {
					return nil, loginstate.ErrStateInvalid
				}
				roots[i].Revoked = true
				roots[i].Version++
			}
		}
		for i := range froots {
			f := &froots[i]
			if f.Binding.SessionID != id || f.Revoked {
				continue
			}
			if families.Version == math.MaxUint64 {
				return nil, loginstate.ErrStateInvalid
			}
			transition, e := machine.Revoke(families, f.Binding.FamilyID, r.ActorID)
			if e != nil {
				return nil, e
			}
			families = transition.State
			events = append(events, refreshAudit(transition.Events)...)
			if f.Version == math.MaxUint64 {
				return nil, loginstate.ErrStateInvalid
			}
			f.Revoked = true
			f.Version++
		}
		changed := false
		for i := range tokens.Tokens {
			t := &tokens.Tokens[i]
			if t.SessionID == id && !t.Revoked {
				t.Revoked = true
				changed = true
			}
		}
		if changed {
			if tokens.Version == math.MaxUint64 {
				return nil, loginstate.ErrStateInvalid
			}
			tokens.Version++
		}
	}
	if families.Version > math.MaxUint64-1 || sessions.Version > math.MaxUint64-1 || tokens.Version > math.MaxUint64-2 {
		return nil, loginstate.ErrStateInvalid
	}
	sessionEnd := now.Add(policy.SessionAbsoluteTTL)
	familyTTL := policy.RefreshTokenTTL
	if familyTTL > policy.SessionAbsoluteTTL {
		familyTTL = policy.SessionAbsoluteTTL
	}
	template := loginstate.Binding{SchemaVersion: loginstate.SchemaVersion, Issuer: s.Scope.Issuer, TenantID: s.Scope.TenantID, SubjectType: "user", SubjectID: s.Scope.SubjectID, AppID: sec.AppID, ClientID: sec.ClientID, SessionID: r.SessionID, AuthVersion: sec.AuthVersion}
	issued, err := machine.IssueWithPolicy(ctx, families, refresh.IssueRequest{LoginBinding: &template, Subject: credential.SubjectRef{Type: credential.SubjectUser, ID: s.Scope.SubjectID, TenantID: s.Scope.TenantID}, ClientID: sec.ClientID, Audience: append([]string(nil), proof.Audience...), Scopes: append([]string(nil), proof.Scopes...), TTL: familyTTL, Actor: r.ActorID, AuthenticatedAt: proof.AuthenticatedAt, AuthenticationMethods: append([]string(nil), proof.Methods...), AuthenticationAssurance: proof.Assurance}, policy)
	if err != nil {
		return nil, err
	}
	if len(issued.Events) != 1 || issued.Plaintext == "" {
		return nil, loginstate.ErrStateInvalid
	}
	familyID := issued.Events[0].FamilyID
	var family refresh.Family
	for _, f := range issued.State.Families {
		if f.ID == familyID {
			family = f
			break
		}
	}
	if !family.CreatedAt.Equal(now) || !family.ExpiresAt.Equal(now.Add(familyTTL)) {
		return nil, loginstate.ErrStateInvalid
	}
	binding := loginstate.Binding{SchemaVersion: loginstate.SchemaVersion, Issuer: s.Scope.Issuer, TenantID: s.Scope.TenantID, SubjectType: "user", SubjectID: s.Scope.SubjectID, AppID: sec.AppID, ClientID: sec.ClientID, SessionID: r.SessionID, FamilyID: familyID, AuthVersion: sec.AuthVersion}
	if binding.Validate() != nil {
		return nil, loginstate.ErrBindingInvalid
	}
	evidence := make([]authn.AuthenticationEvidence, 0, len(proof.Methods))
	for _, method := range proof.Methods {
		evidence = append(evidence, authn.AuthenticationEvidence{Method: authn.AuthMethod(method), Assurance: proof.Assurance, AuthenticatedAt: proof.AuthenticatedAt})
	}
	sessions, ev, err := sm.Create(sessions, session.Record{ID: r.SessionID, Principal: authn.Principal{Type: authn.PrincipalUser, ID: s.Scope.SubjectID, TenantID: s.Scope.TenantID}, TenantID: s.Scope.TenantID, AppID: sec.AppID, Kind: proof.PlatformClass, CreatedAt: now, LastSeenAt: now, AuthenticatedAt: proof.AuthenticatedAt, ExpiresAt: sessionEnd, AuthVersion: legacy, Scopes: append([]string(nil), proof.Scopes...), Audience: append([]string(nil), proof.Audience...), Evidence: evidence}, r.ActorID)
	if err != nil {
		return nil, err
	}
	events = append(events, ev...)
	events = append(events, refreshAudit(issued.Events)...)
	root := loginstate.SessionRoot{Binding: binding, Version: 1, PlatformClass: proof.PlatformClass, CreatedAt: now, LastSeenAt: now, AuthenticatedAt: proof.AuthenticatedAt, ExpiresAt: sessionEnd, AbsoluteExpiresAt: sessionEnd, RememberMe: proof.RememberMe}
	froot := loginstate.FamilyRoot{Binding: binding, Version: 1, CreatedAt: now, ExpiresAt: family.ExpiresAt}
	if err := root.MatchFamily(froot); err != nil {
		return nil, err
	}
	roots = append(roots, root)
	froots = append(froots, froot)
	accessEnd := now.Add(policy.AccessTokenTTL)
	if accessEnd.After(family.ExpiresAt) {
		accessEnd = family.ExpiresAt
	}
	access := loginstate.Access{Profile: loginstate.UserSessionProfile, Binding: binding, TokenID: r.TokenID, IssuedAt: now, NotBefore: now, ExpiresAt: accessEnd, AuthenticatedAt: proof.AuthenticatedAt, Methods: append([]string(nil), proof.Methods...), Assurance: proof.Assurance, Scopes: append([]string(nil), proof.Scopes...), Audience: append([]string(nil), proof.Audience...)}
	if err := access.Validate(); err != nil {
		return nil, err
	}
	guards := []loginstate.VersionGuard{}
	add := func(kind loginstate.AggregateKind, id string, version uint64) {
		guards = append(guards, loginstate.VersionGuard{Scope: s.Scope, Kind: kind, ID: id, Exists: version != 0, Version: version})
	}
	add(loginstate.AccountSecurity, AccountGuardID, sec.AccountVersion)
	add(loginstate.ClientPolicy, ClientPolicyGuardID(sec.AppID, sec.ClientID), sec.ClientPolicyVersion)
	add(loginstate.SessionAggregate, SessionsGuardID, s.Sessions.Version)
	add(loginstate.FamilyAggregate, FamiliesGuardID, s.Refresh.Version)
	add(loginstate.TokenAggregate, TokensGuardID, s.Tokens.Version)
	add(loginstate.AuthorizationProof, proof.ID, proof.Version)
	nextGroups := []AdmissionGroupState{}
	for _, rule := range s.Policy.Rules {
		affected := matchesPlatform(rule, proof.PlatformClass)
		for _, old := range s.SessionRoots {
			if slices.Contains(victims, old.Binding.SessionID) && matchesPlatform(rule, old.PlatformClass) {
				affected = true
			}
		}
		if !affected {
			continue
		}
		key := AdmissionGuardID(sec.AppID, rule.ID)
		version := uint64(0)
		for _, g := range s.Groups {
			if g.ID == key {
				version = g.Version
				break
			}
		}
		if version == math.MaxUint64 {
			return nil, loginstate.ErrStateInvalid
		}
		add(loginstate.AdmissionGroup, key, version)
		nextGroups = append(nextGroups, AdmissionGroupState{ID: key, Version: version + 1})
	}
	deadline := access.ExpiresAt
	if proof.ExpiresAt.Before(deadline) {
		deadline = proof.ExpiresAt
	}
	nextProof := cloneProofs([]LoginProof{proof})[0]
	nextProof.Consumed = true
	nextProof.Version++
	metadata := loginstate.PlanMetadata{SchemaVersion: loginstate.SchemaVersion, OperationID: r.OperationID, RequestFingerprint: r.RequestFingerprint, Kind: loginstate.Login, Scope: s.Scope, CreatedAt: now, ExpectedVersions: guards, ReadGuards: []loginstate.ReadGuard{{Binding: binding, AccountEnabled: true, ClientEnabled: true, AppEnabled: true, CurrentAuthVersion: sec.AuthVersion, NotAfter: deadline}}}
	if err := metadata.Validate(); err != nil {
		return nil, err
	}
	for i := range events {
		events[i].CorrelationID = r.OperationID
	}
	plan := Plan{Metadata: metadata, Changes: Changes{Sessions: &sessions, Refresh: &issued.State, Tokens: &tokens, SessionRoots: roots, FamilyRoots: froots, AdmissionGroups: nextGroups, LoginProofs: []LoginProof{nextProof}}, AuditEvents: events}
	for _, id := range victims {
		plan.OutboxEvents = append(plan.OutboxEvents, OutboxEvent{ID: r.OperationID + "/evict/" + id, OperationID: r.OperationID, Scope: s.Scope, SessionID: id, Kind: "session.evicted"})
	}
	return &LoginCandidate{plan: plan, access: access, refreshPlaintext: issued.Plaintext}, nil
}

func validateLoginSnapshot(s LoginSnapshot, now time.Time) error {
	p, sec := s.Proof, s.Security
	if s.Scope.Validate() != nil || sec.Scope != s.Scope || !canonicalID(sec.AppID) || !canonicalID(sec.ClientID) || sec.AccountVersion == 0 || sec.ClientPolicyVersion == 0 || sec.AuthVersion == 0 || p.Scope != s.Scope || p.AppID != sec.AppID || p.ClientID != sec.ClientID || !canonicalID(p.ID) || !canonicalID(p.PlatformClass) || p.Version == 0 || p.Version == math.MaxUint64 || p.AuthenticatedAt.IsZero() || p.AuthenticatedAt.After(now) || p.ExpiresAt.IsZero() || p.Assurance <= 0 || len(p.Methods) == 0 || len(p.Audience) == 0 || !uniqueIDs(p.Methods) || !uniqueIDs(p.Scopes) || !uniqueIDs(p.Audience) {
		return loginstate.ErrStateInvalid
	}
	return validateNamespace(s)
}

func validateNamespace(s LoginSnapshot) error {
	if s.Scope.Validate() != nil {
		return loginstate.ErrStateInvalid
	}
	for _, v := range []uint64{s.Sessions.Version, s.Refresh.Version, s.Tokens.Version} {
		if v == math.MaxUint64 {
			return loginstate.ErrStateInvalid
		}
	}
	if (s.Sessions.Version == 0 && len(s.Sessions.Records) > 0) || (s.Refresh.Version == 0 && len(s.Refresh.Families) > 0) || (s.Tokens.Version == 0 && len(s.Tokens.Tokens) > 0) {
		return loginstate.ErrStateInvalid
	}
	seen := map[string]bool{}
	for _, g := range s.Groups {
		if !canonicalID(g.ID) || seen[g.ID] || g.Version == math.MaxUint64 {
			return loginstate.ErrStateInvalid
		}
		seen[g.ID] = true
	}
	// Validate entire per-subject namespace before deriving any victims. Reject
	// missing projections rather than silently excluding an existing device.
	if len(s.SessionRoots) != len(s.Sessions.Records) || len(s.FamilyRoots) != len(s.Refresh.Families) {
		return loginstate.ErrStateInvalid
	}
	seen = map[string]bool{}
	for _, r := range s.SessionRoots {
		if r.Validate() != nil || r.Binding.Scope() != s.Scope || seen[r.Binding.SessionID] {
			return loginstate.ErrStateInvalid
		}
		seen[r.Binding.SessionID] = true
		record, ok := s.Sessions.Find(r.Binding.SessionID)
		if !ok || record.Principal.ID != s.Scope.SubjectID || record.Principal.Type != authn.PrincipalUser || record.Principal.Actor != nil || record.TenantID != s.Scope.TenantID || record.Principal.TenantID != s.Scope.TenantID || record.AppID != r.Binding.AppID || record.Kind != r.PlatformClass || record.Version != r.Version || !record.CreatedAt.Equal(r.CreatedAt) || !record.LastSeenAt.Equal(r.LastSeenAt) || !record.AuthenticatedAt.Equal(r.AuthenticatedAt) || !record.ExpiresAt.Equal(r.ExpiresAt) || (record.Status != session.StatusActive && record.Status != session.StatusRevoked) || (record.Status == session.StatusRevoked) != r.Revoked {
			return loginstate.ErrStateInvalid
		}
		version, e := loginstate.AuthVersionFromLegacy(record.AuthVersion)
		if e != nil || version != r.Binding.AuthVersion {
			return loginstate.ErrStateInvalid
		}
		matches := 0
		for _, f := range s.FamilyRoots {
			if f.Binding.SessionID == r.Binding.SessionID {
				if r.MatchFamily(f) != nil {
					return loginstate.ErrStateInvalid
				}
				matches++
			}
		}
		if matches != 1 {
			return loginstate.ErrStateInvalid
		}
	}
	seen = map[string]bool{}
	for _, f := range s.FamilyRoots {
		if f.Validate() != nil || f.Binding.Scope() != s.Scope || seen[f.Binding.FamilyID] {
			return loginstate.ErrStateInvalid
		}
		seen[f.Binding.FamilyID] = true
		ownerCount := 0
		for _, owner := range s.SessionRoots {
			if owner.Binding == f.Binding {
				ownerCount++
			}
		}
		if ownerCount != 1 {
			return loginstate.ErrStateInvalid
		}
		matches := 0
		for _, record := range s.Refresh.Families {
			if record.ID == f.Binding.FamilyID {
				matches++
				if record.LoginBinding == nil || record.LoginBinding.Match(f.Binding) != nil || record.Subject.ID != s.Scope.SubjectID || record.Subject.TenantID != s.Scope.TenantID || record.Subject.Type != credential.SubjectUser || record.ClientID != f.Binding.ClientID || record.Version != f.Version || !record.CreatedAt.Equal(f.CreatedAt) || !record.ExpiresAt.Equal(f.ExpiresAt) || (record.Status != refresh.FamilyActive && record.Status != refresh.FamilyRevoked) || (record.Status == refresh.FamilyRevoked) != f.Revoked {
					return loginstate.ErrStateInvalid
				}
			}
		}
		if matches != 1 {
			return loginstate.ErrStateInvalid
		}
	}
	for _, t := range s.Tokens.Tokens {
		if t.Issuer != s.Scope.Issuer || t.TenantID != s.Scope.TenantID || t.AccountID != s.Scope.SubjectID {
			return loginstate.ErrStateInvalid
		}
		matches := 0
		for _, f := range s.FamilyRoots {
			if t.FamilyID == f.Binding.FamilyID && t.SessionID == f.Binding.SessionID && t.ClientID == f.Binding.ClientID {
				matches++
			}
		}
		if matches != 1 {
			return loginstate.ErrStateInvalid
		}
	}
	return nil
}

func refreshAudit(values []refresh.Event) []audit.Event {
	out := make([]audit.Event, len(values))
	for i, e := range values {
		out[i] = e.AuditEvent()
	}
	return out
}
