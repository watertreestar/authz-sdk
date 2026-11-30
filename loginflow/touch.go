package loginflow

import (
	"context"
	"math"
	"time"

	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/authn/session"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

type ActivityKind string

const (
	InteractiveActivity ActivityKind = "interactive"
	BackgroundActivity  ActivityKind = "background"
	RefreshActivity     ActivityKind = "refresh"
)

// TouchRequest is built by trusted route/business admission policy AFTER
// authentication/Step-up/authorization. Activity must not come from a client
// header. Access contains verified claims; Record comes from committed facts.
type TouchRequest struct {
	OperationID, RequestFingerprint string
	Activity                        ActivityKind
	Access                          loginstate.Access
}
type TouchSnapshot struct {
	State  LoginSnapshot
	Record loginstate.TokenRecord
}

type TouchIntent struct {
	Binding                                       loginstate.Binding
	ObservedSessionVersion                        uint64
	At                                            time.Time
	SessionDeadline, FamilyDeadline, IdleDeadline time.Time
}

// PlanTouch revalidates exact access and online facts. Background and refresh
// return nil (no write) after validation; neither can keep a login alive. A
// successful interactive plan changes ONLY LastSeenAt and session versions.
func PlanTouch(input TouchSnapshot, r TouchRequest, now time.Time) (*Plan, error) {
	if now.IsZero() {
		return nil, loginstate.ErrStateInvalid
	}
	switch r.Activity {
	case InteractiveActivity, BackgroundActivity, RefreshActivity:
	default:
		return nil, loginstate.ErrStateInvalid
	}
	s := input.State
	if err := validateNamespace(s); err != nil {
		return nil, err
	}
	b := r.Access.Binding
	if b.Scope() != s.Scope {
		return nil, loginstate.ErrBindingInvalid
	}
	var sr loginstate.SessionRoot
	var fr loginstate.FamilyRoot
	for _, v := range s.SessionRoots {
		if v.Binding == b {
			sr = v
		}
	}
	for _, v := range s.FamilyRoots {
		if v.Binding == b {
			fr = v
		}
	}
	// The access projection must correspond to an actual tracked credential,
	// not merely a resolver copying incoming claims back into Record.
	tracked := false
	for _, t := range s.Tokens.Tokens {
		if t.Kind == "access_token" && t.ID == r.Access.TokenID && t.SessionID == b.SessionID && t.FamilyID == b.FamilyID && t.ClientID == b.ClientID && t.ExpiresAt.Equal(r.Access.ExpiresAt) && !t.Revoked && !t.Consumed {
			tracked = true
		}
	}
	if !tracked || input.Record.Version != s.Tokens.Version {
		return nil, loginstate.ErrBindingInvalid
	}
	policy := s.Policy.Lifetime
	if policy.TouchInterval < 0 || (policy.SessionIdleTTL > 0 && policy.TouchInterval >= policy.SessionIdleTTL) {
		return nil, loginstate.ErrStateInvalid
	}
	evaluation, err := loginstate.EvaluateLifecycle(r.Access, loginstate.Snapshot{Token: input.Record, Session: sr, Family: fr, Security: s.Security, Policy: loginstate.Policy{SessionAbsoluteTTL: policy.SessionAbsoluteTTL, SessionIdleTTL: policy.SessionIdleTTL}}, now)
	if err != nil {
		return nil, err
	}
	if r.Activity != InteractiveActivity || !policy.SlidingExpiration || policy.SessionIdleTTL == 0 {
		return nil, nil
	}
	if policy.TouchInterval > 0 && now.Before(sr.LastSeenAt.Add(policy.TouchInterval)) {
		return nil, nil
	}
	if sr.Version == math.MaxUint64 || s.Sessions.Version == math.MaxUint64 {
		return nil, loginstate.ErrStateInvalid
	}
	deadline := evaluation.SessionDeadline
	for _, d := range []time.Time{evaluation.FamilyDeadline, evaluation.IdleDeadline, r.Access.ExpiresAt} {
		if !d.IsZero() && d.Before(deadline) {
			deadline = d
		}
	}
	sessions, events, err := session.NewMachine(func() time.Time { return now }).Touch(s.Sessions, b.SessionID, now, b.SubjectID)
	if err != nil {
		return nil, err
	}
	roots := append([]loginstate.SessionRoot(nil), s.SessionRoots...)
	for i := range roots {
		if roots[i].Binding == b {
			roots[i].LastSeenAt = now
			roots[i].Version++
		}
	}
	guards := []loginstate.VersionGuard{}
	add := func(kind loginstate.AggregateKind, id string, v uint64) {
		guards = append(guards, loginstate.VersionGuard{Scope: s.Scope, Kind: kind, ID: id, Exists: v != 0, Version: v})
	}
	add(loginstate.AccountSecurity, AccountGuardID, s.Security.AccountVersion)
	add(loginstate.ClientPolicy, ClientPolicyGuardID(b.AppID, b.ClientID), s.Security.ClientPolicyVersion)
	add(loginstate.SessionAggregate, SessionsGuardID, s.Sessions.Version)
	add(loginstate.FamilyAggregate, FamiliesGuardID, s.Refresh.Version)
	add(loginstate.TokenAggregate, TokensGuardID, s.Tokens.Version)
	for i := range events {
		events[i].CorrelationID = r.OperationID
	}
	refreshState := s.Refresh.Clone()
	tokens := s.Tokens.Clone()
	p := Plan{Metadata: loginstate.PlanMetadata{SchemaVersion: loginstate.SchemaVersion, OperationID: r.OperationID, RequestFingerprint: r.RequestFingerprint, Kind: loginstate.Touch, Scope: s.Scope, CreatedAt: now, ExpectedVersions: guards, ReadGuards: []loginstate.ReadGuard{{Binding: b, AccountEnabled: true, ClientEnabled: true, AppEnabled: true, CurrentAuthVersion: b.AuthVersion, NotAfter: deadline}}}, Changes: Changes{Sessions: &sessions, Refresh: &refreshState, Tokens: &tokens, SessionRoots: roots, FamilyRoots: append([]loginstate.FamilyRoot(nil), s.FamilyRoots...)}, AuditEvents: events, Touch: &TouchIntent{Binding: b, ObservedSessionVersion: sr.Version, At: now, SessionDeadline: evaluation.SessionDeadline, FamilyDeadline: evaluation.FamilyDeadline, IdleDeadline: evaluation.IdleDeadline}}
	if err := ValidateTouchPlan(p); err != nil {
		return nil, err
	}
	return &p, nil
}

// CommitTouch must complete BEFORE an irreversible business handler. It does
// not retry conflicts or ambiguous commits, and never replays business work.
// Even an operation replay is not a new activity proof: reload/revalidate rather
// than letting an old success bypass a subsequent revocation.
func CommitTouch(ctx context.Context, c Committer, p Plan) error {
	if c == nil {
		return sdkerr.ErrInvalidConfiguration
	}
	if err := ValidateTouchPlan(p); err != nil {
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
	return receipt.CheckPublication(p.Metadata, digest)
}

func ValidateTouchPlan(p Plan) error {
	if err := p.Metadata.Validate(); err != nil {
		return err
	}
	t, c := p.Touch, p.Changes
	if t == nil || p.Revocation != nil || p.Metadata.Kind != loginstate.Touch || t.Binding.Validate() != nil || t.Binding.Scope() != p.Metadata.Scope || t.ObservedSessionVersion == 0 || t.ObservedSessionVersion == math.MaxUint64 || !t.At.Equal(p.Metadata.CreatedAt) || c.Sessions == nil || c.Refresh == nil || c.Tokens == nil || c.AccountSecurity != nil || c.OAuth != nil || len(c.LoginProofs) != 0 || len(c.AdmissionGroups) != 0 || len(p.OutboxEvents) != 0 || len(p.Metadata.ReadGuards) != 1 || len(p.AuditEvents) != 1 {
		return loginstate.ErrStateInvalid
	}
	guard := p.Metadata.ReadGuards[0]
	if guard.Binding != t.Binding {
		return loginstate.ErrStateInvalid
	}
	for _, d := range []time.Time{t.SessionDeadline, t.FamilyDeadline, t.IdleDeadline} {
		if d.IsZero() || !t.At.Before(d) || guard.NotAfter.After(d) {
			return loginstate.ErrStateInvalid
		}
	}
	required := map[loginstate.AggregateKind]string{loginstate.AccountSecurity: AccountGuardID, loginstate.ClientPolicy: ClientPolicyGuardID(t.Binding.AppID, t.Binding.ClientID), loginstate.SessionAggregate: SessionsGuardID, loginstate.FamilyAggregate: FamiliesGuardID, loginstate.TokenAggregate: TokensGuardID}
	if len(p.Metadata.ExpectedVersions) != len(required) {
		return loginstate.ErrStateInvalid
	}
	for _, g := range p.Metadata.ExpectedVersions {
		if required[g.Kind] != g.ID || !g.Exists {
			return loginstate.ErrStateInvalid
		}
		switch g.Kind {
		case loginstate.SessionAggregate:
			if g.Version == math.MaxUint64 || c.Sessions.Version != g.Version+1 {
				return loginstate.ErrStateInvalid
			}
		case loginstate.FamilyAggregate:
			if c.Refresh.Version != g.Version {
				return loginstate.ErrStateInvalid
			}
		case loginstate.TokenAggregate:
			if c.Tokens.Version != g.Version {
				return loginstate.ErrStateInvalid
			}
		}
	}
	found := false
	for _, r := range c.SessionRoots {
		if r.Binding == t.Binding {
			if r.Validate() != nil || r.Revoked || r.Version != t.ObservedSessionVersion+1 || !r.LastSeenAt.Equal(t.At) {
				return loginstate.ErrStateInvalid
			}
			found = true
		}
	}
	e := p.AuditEvents[0]
	if !found || !e.Valid() || e.Action != "session.touched" || e.SessionID != t.Binding.SessionID || e.TenantID != t.Binding.TenantID {
		return loginstate.ErrStateInvalid
	}
	return nil
}
