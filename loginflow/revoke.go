package loginflow

import (
	"context"
	"math"
	"sort"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/authn/session"
	"github.com/watertreestar/authz-sdk/credential/refresh"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

// AccountSecurityChange is scoped to the internal subject, across ALL its apps.
// Version and AuthVersion both advance atomically. A false Enabled freezes the
// account; revocation commands never unfreeze/re-enable an account.
type AccountSecurityChange struct {
	Scope                loginstate.Scope
	Version, AuthVersion uint64
	Enabled              bool
}

// RevocationAuthority is trusted host authorization, NOT client input or a
// boolean inferred from a valid token. Host policy/Step-up validates it and
// atomically rechecks its version/expiry at commit. Self limits the actor to the
// same internal subject; Manage permits authorized cross-subject operations in
// the same tenant. This does not grant cross-tenant or cross-issuer authority.
type RevocationAuthority struct {
	ID           string
	Version      uint64
	Actor        loginstate.Scope
	Target       loginstate.Scope
	Self, Manage bool
	ExpiresAt    time.Time
}

type RevocationIntent struct {
	Kind                            loginstate.OperationKind
	Target                          loginstate.Scope
	AppID, SessionID, PlatformClass string
	KeepSessionID                   string // only for RevokeOthers / RevokeAllOthers
	Actor                           loginstate.Scope
	AuthorityID                     string
	AuthorityExpiresAt              time.Time
	Reason                          string
	Freeze                          bool
}

type RevokeRequest struct{ OperationID, RequestFingerprint, Reason string }
type RevokeSessionRequest struct {
	RevokeRequest
	AppID, SessionID string
}
type RevokeGroupRequest struct {
	RevokeRequest
	AppID, PlatformClass string
}
type RevokeAppRequest struct {
	RevokeRequest
	AppID string
}
type RevokeSubjectRequest struct {
	RevokeRequest
	Freeze bool
}

type RevokeOthersRequest struct {
	RevokeRequest
	AppID, KeepSessionID string
}

type RevokeAllOthersRequest struct {
	RevokeRequest
	AppID, KeepSessionID string
}

// PlanRevokeOthers revokes every other session in one app in a single plan.
// The retained session must still be active and belong to the snapshot's
// current app/client policy. Complete aggregate CAS also fences concurrent login.
func PlanRevokeOthers(s LoginSnapshot, r RevokeOthersRequest, a RevocationAuthority, now time.Time) (Plan, error) {
	if !canonicalID(r.AppID) || !canonicalID(r.KeepSessionID) {
		return Plan{}, loginstate.ErrStateInvalid
	}
	return planRevoke(s, r.RevokeRequest, a, RevocationIntent{Kind: loginstate.RevokeOthers, AppID: r.AppID, KeepSessionID: r.KeepSessionID}, now)
}

// PlanRevokeAllOthers retains one active session (AppID + KeepSessionID) and
// atomically revokes every other session of the subject across all apps,
// without advancing AuthVersion or freezing the account.
func PlanRevokeAllOthers(s LoginSnapshot, r RevokeAllOthersRequest, a RevocationAuthority, now time.Time) (Plan, error) {
	if !canonicalID(r.AppID) || !canonicalID(r.KeepSessionID) {
		return Plan{}, loginstate.ErrStateInvalid
	}
	return planRevoke(s, r.RevokeRequest, a, RevocationIntent{Kind: loginstate.RevokeAllOthers, AppID: r.AppID, KeepSessionID: r.KeepSessionID}, now)
}

func selectsSession(intent RevocationIntent, root loginstate.SessionRoot) bool {
	b := root.Binding
	switch intent.Kind {
	case loginstate.RevokeSubject:
		return true
	case loginstate.RevokeAllOthers:
		return !(b.AppID == intent.AppID && b.SessionID == intent.KeepSessionID)
	}
	if b.AppID != intent.AppID {
		return false
	}
	switch intent.Kind {
	case loginstate.RevokeSession:
		return b.SessionID == intent.SessionID
	case loginstate.RevokeGroup:
		return root.PlatformClass == intent.PlatformClass
	case loginstate.RevokeApp:
		return true
	case loginstate.RevokeOthers:
		return b.SessionID != intent.KeepSessionID
	}
	return false
}

// PlanRevokeSession never interprets empty IDs as "all sessions".
func PlanRevokeSession(s LoginSnapshot, r RevokeSessionRequest, a RevocationAuthority, now time.Time) (Plan, error) {
	if !canonicalID(r.AppID) || !canonicalID(r.SessionID) {
		return Plan{}, loginstate.ErrStateInvalid
	}
	return planRevoke(s, r.RevokeRequest, a, RevocationIntent{Kind: loginstate.RevokeSession, AppID: r.AppID, SessionID: r.SessionID}, now)
}
func PlanRevokeGroup(s LoginSnapshot, r RevokeGroupRequest, a RevocationAuthority, now time.Time) (Plan, error) {
	if !canonicalID(r.AppID) || !canonicalID(r.PlatformClass) {
		return Plan{}, loginstate.ErrStateInvalid
	}
	return planRevoke(s, r.RevokeRequest, a, RevocationIntent{Kind: loginstate.RevokeGroup, AppID: r.AppID, PlatformClass: r.PlatformClass}, now)
}

// PlanRevokeApp revokes every active session, refresh family and token of the
// target subject within one AppID regardless of ClientID or PlatformClass,
// preserving sessions in other apps without advancing AuthVersion or freezing.
func PlanRevokeApp(s LoginSnapshot, r RevokeAppRequest, a RevocationAuthority, now time.Time) (Plan, error) {
	if !canonicalID(r.AppID) {
		return Plan{}, loginstate.ErrStateInvalid
	}
	return planRevoke(s, r.RevokeRequest, a, RevocationIntent{Kind: loginstate.RevokeApp, AppID: r.AppID}, now)
}

// Subject revocation covers the full issuer/tenant/subject namespace, not an
// optional app subset. Repeated operations use the same OperationID; a NEW
// subject-revoke command deliberately advances the barrier again to catch new
// logins. No revocation event is duplicated for already-revoked sessions.
func PlanRevokeSubject(s LoginSnapshot, r RevokeSubjectRequest, a RevocationAuthority, now time.Time) (Plan, error) {
	return planRevoke(s, r.RevokeRequest, a, RevocationIntent{Kind: loginstate.RevokeSubject, Freeze: r.Freeze}, now)
}

func planRevoke(s LoginSnapshot, r RevokeRequest, a RevocationAuthority, intent RevocationIntent, now time.Time) (Plan, error) {
	if now.IsZero() || !canonicalID(r.Reason) || s.Scope.Validate() != nil || s.Security.Scope != s.Scope || s.Security.AccountVersion == 0 || s.Security.AuthVersion == 0 {
		return Plan{}, loginstate.ErrStateInvalid
	}
	if err := validateAuthority(a, s.Scope, now); err != nil {
		return Plan{}, err
	}
	if err := validateNamespace(s); err != nil {
		return Plan{}, err
	}
	intent.Target = s.Scope
	intent.Actor = a.Actor
	intent.AuthorityID = a.ID
	intent.AuthorityExpiresAt = a.ExpiresAt
	intent.Reason = r.Reason
	sessions := s.Sessions.Clone()
	families := s.Refresh.Clone()
	tokens := s.Tokens.Clone()
	roots := append([]loginstate.SessionRoot(nil), s.SessionRoots...)
	froots := append([]loginstate.FamilyRoot(nil), s.FamilyRoots...)
	guards := []loginstate.VersionGuard{}
	add := func(kind loginstate.AggregateKind, id string, v uint64) {
		guards = append(guards, loginstate.VersionGuard{Scope: s.Scope, Kind: kind, ID: id, Version: v, Exists: v != 0})
	}
	add(loginstate.AccountSecurity, AccountGuardID, s.Security.AccountVersion)
	add(loginstate.SessionAggregate, SessionsGuardID, s.Sessions.Version)
	add(loginstate.FamilyAggregate, FamiliesGuardID, s.Refresh.Version)
	add(loginstate.TokenAggregate, TokensGuardID, s.Tokens.Version)
	add(loginstate.RevocationAuthority, a.ID, a.Version)
	var readGuards []loginstate.ReadGuard
	if intent.Kind == loginstate.RevokeOthers || intent.Kind == loginstate.RevokeAllOthers {
		guard, err := retainedSessionGuard(s, intent, now)
		if err != nil {
			return Plan{}, err
		}
		readGuards = []loginstate.ReadGuard{guard}
		add(loginstate.ClientPolicy, ClientPolicyGuardID(guard.Binding.AppID, guard.Binding.ClientID), s.Security.ClientPolicyVersion)
	}
	selected := map[string]bool{}
	found := false
	events := []audit.Event{}
	outbox := []OutboxEvent{}
	sm := session.NewMachine(func() time.Time { return now })
	// Sort IDs so event and mutation order is deterministic even when a resolver
	// returns roots in different orders.
	ids := []string{}
	for _, root := range roots {
		b := root.Binding
		if selectsSession(intent, root) {
			found = true
			selected[b.SessionID] = true
			ids = append(ids, b.SessionID)
		}
	}
	if intent.Kind == loginstate.RevokeSession && !found {
		return Plan{}, loginstate.ErrBindingInvalid
	}
	sort.Strings(ids)
	for _, id := range ids {
		for i := range roots {
			root := &roots[i]
			if root.Binding.SessionID != id || root.Revoked {
				continue
			}
			if root.Version == math.MaxUint64 || sessions.Version == math.MaxUint64 {
				return Plan{}, loginstate.ErrStateInvalid
			}
			next, ev, err := sm.Revoke(sessions, id, a.Actor.SubjectID)
			if err != nil {
				return Plan{}, err
			}
			sessions = next
			root.Revoked = true
			root.Version++
			events = append(events, ev...)
			outbox = append(outbox, OutboxEvent{ID: r.OperationID + "/revoke/" + id, OperationID: r.OperationID, Scope: s.Scope, SessionID: id, Kind: "session.revoked"})
		}
	}
	for i := range froots {
		f := &froots[i]
		if !selected[f.Binding.SessionID] || f.Revoked {
			continue
		}
		if f.Version == math.MaxUint64 || families.Version == math.MaxUint64 {
			return Plan{}, loginstate.ErrStateInvalid
		}
		// No cryptographic provider call is needed to revoke known owned metadata.
		index := -1
		for j := range families.Families {
			if families.Families[j].ID == f.Binding.FamilyID {
				index = j
			}
		}
		if index < 0 {
			return Plan{}, loginstate.ErrStateInvalid
		}
		record := &families.Families[index]
		if record.Version == math.MaxUint64 {
			return Plan{}, loginstate.ErrStateInvalid
		}
		record.Status = refresh.FamilyRevoked
		record.Version++
		record.UpdatedAt = now
		families.Version++
		f.Revoked = true
		f.Version++
	}
	changed := false
	for i := range tokens.Tokens {
		if selected[tokens.Tokens[i].SessionID] && !tokens.Tokens[i].Revoked {
			tokens.Tokens[i].Revoked = true
			changed = true
		}
	}
	if changed {
		if tokens.Version == math.MaxUint64 {
			return Plan{}, loginstate.ErrStateInvalid
		}
		tokens.Version++
	}
	groups := []AdmissionGroupState{}
	// Group versions are advisory admission fences in addition to the complete
	// session snapshot fence. All affected existing groups are guarded, including
	// other apps; no app's rule list is assumed to cover another app.
	sortedGroups := append([]AdmissionGroupState(nil), s.Groups...)
	sort.Slice(sortedGroups, func(i, j int) bool { return sortedGroups[i].ID < sortedGroups[j].ID })
	for _, group := range sortedGroups {
		if group.Version == math.MaxUint64 {
			return Plan{}, loginstate.ErrStateInvalid
		}
		add(loginstate.AdmissionGroup, group.ID, group.Version)
		if len(events) > 0 {
			groups = append(groups, AdmissionGroupState{ID: group.ID, Version: group.Version + 1})
		}
	}
	var security *AccountSecurityChange
	if intent.Kind == loginstate.RevokeSubject {
		version, err := loginstate.NextAuthVersion(s.Security.AuthVersion)
		if err != nil || s.Security.AccountVersion == math.MaxUint64 {
			return Plan{}, loginstate.ErrStateInvalid
		}
		security = &AccountSecurityChange{Scope: s.Scope, Version: s.Security.AccountVersion + 1, AuthVersion: version, Enabled: s.Security.AccountEnabled && !intent.Freeze}
		events = append(events, audit.Event{SchemaVersion: audit.SchemaVersion, Category: audit.CategorySession, Action: "login.subject_barrier_advanced", Outcome: audit.OutcomeSuccess, TenantID: s.Scope.TenantID, Actor: audit.Identity{ID: a.Actor.SubjectID, TenantID: a.Actor.TenantID}, Subject: audit.Identity{Type: "user", ID: s.Scope.SubjectID, TenantID: s.Scope.TenantID}, StateVersion: security.Version, At: now})
	}
	for i := range events {
		events[i].CorrelationID = r.OperationID
		events[i].Reason = r.Reason
	}
	p := Plan{Metadata: loginstate.PlanMetadata{SchemaVersion: loginstate.SchemaVersion, OperationID: r.OperationID, RequestFingerprint: r.RequestFingerprint, Kind: intent.Kind, Scope: s.Scope, CreatedAt: now, ExpectedVersions: guards, ReadGuards: readGuards}, Changes: Changes{Sessions: &sessions, Refresh: &families, Tokens: &tokens, SessionRoots: roots, FamilyRoots: froots, AdmissionGroups: groups, AccountSecurity: security}, AuditEvents: events, OutboxEvents: outbox, Revocation: &intent}
	if err := ValidateRevokePlan(p); err != nil {
		return Plan{}, err
	}
	return p, nil
}

func retainedSessionGuard(s LoginSnapshot, intent RevocationIntent, now time.Time) (loginstate.ReadGuard, error) {
	for _, root := range s.SessionRoots {
		if root.Binding.SessionID != intent.KeepSessionID || root.Binding.AppID != intent.AppID {
			continue
		}
		for _, family := range s.FamilyRoots {
			if family.Binding != root.Binding {
				continue
			}
			entry := SessionEntry{Session: root, Family: family, Security: s.Security, Policy: loginstate.Policy{SessionAbsoluteTTL: s.Policy.Lifetime.SessionAbsoluteTTL, SessionIdleTTL: s.Policy.Lifetime.SessionIdleTTL}}
			view, err := projectSession(s.Scope, entry, now)
			if err != nil {
				return loginstate.ReadGuard{}, err
			}
			if view.Status != SessionActive {
				return loginstate.ReadGuard{}, loginstate.ErrSessionInactive
			}
			return loginstate.ReadGuard{Binding: root.Binding, AccountEnabled: true, ClientEnabled: true, AppEnabled: true, CurrentAuthVersion: s.Security.AuthVersion, NotAfter: view.ExpiresAt}, nil
		}
	}
	return loginstate.ReadGuard{}, loginstate.ErrBindingInvalid
}

func validateAuthority(a RevocationAuthority, target loginstate.Scope, now time.Time) error {
	if !canonicalID(a.ID) || a.Version == 0 || a.Actor.Validate() != nil || a.Target != target || a.Actor.Issuer != target.Issuer || a.Actor.TenantID != target.TenantID || !now.Before(a.ExpiresAt) || (!a.Manage && !(a.Self && a.Actor == target)) {
		return loginstate.ErrBindingInvalid
	}
	return nil
}

// CommitRevocation accepts idempotent successful receipts but never releases
// secrets. On a replay it verifies operation identity, not the new candidate's
// digest (a retried plan can differ after the first commit). Host operation
// scope+fingerprint matching is mandatory. Unknown commit outcomes stay errors.
func CommitRevocation(ctx context.Context, c Committer, p Plan) error {
	if c == nil {
		return sdkerr.ErrInvalidConfiguration
	}
	if err := ValidateRevokePlan(p); err != nil {
		return err
	}
	digest, err := DigestPlan(p)
	if err != nil {
		return err
	}
	receipt, err := c.CommitLifecycle(ctx, p.Clone())
	if err != nil {
		return err
	}
	if receipt.Replayed && receipt.Status == loginstate.Committed && receipt.OperationID == p.Metadata.OperationID && !receipt.CommittedAt.IsZero() {
		return nil
	}
	return receipt.CheckPublication(p.Metadata, digest)
}
