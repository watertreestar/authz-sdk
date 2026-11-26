package loginflow

import (
	"context"
	"math"
	"time"

	root "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/authn/session"
	"github.com/watertreestar/authz-sdk/credential/refresh"
	"github.com/watertreestar/authz-sdk/oauthflow"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

// RefreshRequest is host-authored after OAuth client validation. This entry is
// Public-Client-only: confidential clients require a separate verified-client
// adapter, not an unchecked boolean claiming client authentication succeeded.
type RefreshRequest struct {
	OperationID, RequestFingerprint, TokenID, ActorID string
	ClientID                                          string
	Token                                             string
	Scopes, Audience                                  []string // optional narrowing only
}

// RefreshSnapshot uses the same complete subject namespace as LoginSnapshot.
// ClientType must come from authoritative registration, not request input.
type RefreshSnapshot struct {
	State      LoginSnapshot
	ClientType string
}

type RefreshCandidate struct {
	pair  *LoginCandidate
	plan  Plan
	reuse bool
}

func (c *RefreshCandidate) Plan() Plan {
	if c == nil {
		return Plan{}
	}
	if c.pair != nil {
		return c.pair.Plan()
	}
	return c.plan.Clone()
}
func (c *RefreshCandidate) ReuseDetected() bool { return c != nil && c.reuse }
func (c *RefreshCandidate) Access() loginstate.Access {
	if c == nil || c.pair == nil {
		return loginstate.Access{}
	}
	return c.pair.Access()
}

// PlanRefresh checks secret ownership before constructing any mutation. Old
// access tokens need not still be valid. Refresh never touches LastSeenAt.
func PlanRefresh(ctx context.Context, input RefreshSnapshot, r RefreshRequest, m *refresh.Machine, now time.Time) (*RefreshCandidate, error) {
	if input.ClientType != "public" {
		return nil, loginstate.ErrStateInvalid
	}
	return planRefresh(ctx, input, r, m, now)
}

// PlanRefreshWithClientVerifier authenticates confidential clients before any
// secret rotation. Registration must be current and protected by policy CAS.
func PlanRefreshWithClientVerifier(ctx context.Context, input RefreshSnapshot, r RefreshRequest, m *refresh.Machine, client oauthflow.ClientDefinition, proof oauthflow.ClientAuthenticationInput, v oauthflow.ClientAuthenticationVerifier, now time.Time) (*RefreshCandidate, error) {
	if client.Version == 0 || input.ClientType != "confidential" || client.ID != r.ClientID || client.ID != input.State.Security.ClientID || client.AppID != input.State.Security.AppID || client.TenantID != input.State.Scope.TenantID {
		return nil, loginstate.ErrBindingInvalid
	}
	allowed := false
	for _, g := range client.GrantTypes {
		if g == oauthflow.GrantRefreshToken {
			allowed = true
		}
	}
	if !allowed {
		return nil, loginstate.ErrBindingInvalid
	}
	if _, err := oauthflow.AuthenticateClient(ctx, client, proof, v, now); err != nil {
		return nil, err
	}
	c, err := planRefresh(ctx, input, r, m, now)
	if err != nil {
		return nil, err
	}
	p := &c.plan
	if c.pair != nil {
		p = &c.pair.plan
	}
	p.Metadata.ExpectedVersions = append(p.Metadata.ExpectedVersions, loginstate.VersionGuard{Scope: input.State.Scope, Kind: loginstate.ClientRegistration, ID: client.ID, Exists: true, Version: client.Version})
	return c, nil
}

func planRefresh(ctx context.Context, input RefreshSnapshot, r RefreshRequest, m *refresh.Machine, now time.Time) (*RefreshCandidate, error) {
	s := input.State
	if m == nil || (input.ClientType != "public" && input.ClientType != "confidential") || now.IsZero() || !now.Equal(now.Truncate(time.Second)) || !canonicalID(r.ClientID) || r.ClientID != s.Security.ClientID || !canonicalID(r.TokenID) || !canonicalID(r.ActorID) {
		return nil, loginstate.ErrStateInvalid
	}
	if err := validateNamespace(s); err != nil {
		return nil, err
	}
	f, token, err := m.InspectForClient(ctx, s.Refresh, r.Token, r.ClientID)
	if err != nil {
		return nil, err
	}
	if f.LoginBinding == nil || f.LoginBinding.Scope() != s.Scope || f.LoginBinding.AppID != s.Security.AppID {
		return nil, loginstate.ErrBindingInvalid
	}
	b := *f.LoginBinding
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
	sec := s.Security
	p := s.Policy.Lifetime
	// Already-revoked or expired chains cannot mint anything. Reuse of a live
	// chain requires a durable security result, not a discarded error.
	reuse := token.Status == refresh.TokenConsumed
	if token.Status != refresh.TokenCurrent && !reuse {
		return nil, loginstate.ErrBindingInvalid
	}
	if sr.Revoked || fr.Revoked || f.Status != refresh.FamilyActive {
		return nil, loginstate.ErrSessionInactive
	}
	if sec.Scope != s.Scope || sec.AppID != b.AppID || sec.ClientID != b.ClientID || sec.AccountVersion == 0 || sec.ClientPolicyVersion == 0 {
		return nil, loginstate.ErrBindingInvalid
	}
	if sec.AuthVersion != b.AuthVersion {
		return nil, loginstate.ErrVersionStale
	}
	if !sec.AccountEnabled || !sec.ClientEnabled || !sec.AppEnabled || !sec.UserSessionAllowed {
		return nil, loginstate.ErrSessionInactive
	}
	if !p.AllowRefresh || p.AccessTokenTTL <= 0 || p.SessionIdleTTL < 0 || p.SessionAbsoluteTTL < 0 || p.AccessTokenTTL%time.Second != 0 || s.Tokens.Version > math.MaxUint64-2 || f.Version == math.MaxUint64 || sr.Version == math.MaxUint64 {
		return nil, loginstate.ErrStateInvalid
	}
	deadline := sr.ExpiresAt
	if sr.AbsoluteExpiresAt.Before(deadline) {
		deadline = sr.AbsoluteExpiresAt
	}
	if f.ExpiresAt.Before(deadline) {
		deadline = f.ExpiresAt
	}
	if p.SessionAbsoluteTTL > 0 && sr.CreatedAt.Add(p.SessionAbsoluteTTL).Before(deadline) {
		deadline = sr.CreatedAt.Add(p.SessionAbsoluteTTL)
	}
	if p.SessionIdleTTL > 0 && sr.LastSeenAt.Add(p.SessionIdleTTL).Before(deadline) {
		deadline = sr.LastSeenAt.Add(p.SessionIdleTTL)
	}
	if sr.LastSeenAt.After(now) || sr.CreatedAt.After(now) || f.CreatedAt.After(now) || f.AuthenticatedAt.After(now) {
		return nil, loginstate.ErrStateInvalid
	}
	if !now.Before(deadline) {
		return nil, loginstate.ErrSessionInactive
	}
	scopes := append([]string(nil), f.Scopes...)
	audience := append([]string(nil), f.Audience...)
	if len(r.Scopes) > 0 {
		if !subset(r.Scopes, scopes) {
			return nil, loginstate.ErrBindingInvalid
		}
		scopes = append([]string(nil), r.Scopes...)
	}
	if len(r.Audience) > 0 {
		if !subset(r.Audience, audience) {
			return nil, loginstate.ErrBindingInvalid
		}
		audience = append([]string(nil), r.Audience...)
	}
	if p.MaxAccessTokenTTL > 0 && p.AccessTokenTTL > p.MaxAccessTokenTTL {
		return nil, loginstate.ErrStateInvalid
	}
	for _, method := range f.AuthenticationMethods {
		if p.MethodDisabled(method) {
			return nil, loginstate.ErrSessionInactive
		}
	}
	// Machine verifies the digest a second time while computing the rotation;
	// clocks must agree and family binding must survive unchanged.
	transition, err := m.RotateForLogin(ctx, s.Refresh, r.Token, b, r.ActorID)
	if err != nil {
		return nil, err
	}
	if len(transition.Events) != 1 || !transition.Events[0].At.Equal(now) {
		return nil, loginstate.ErrStateInvalid
	}
	nextF := refresh.Family{}
	for _, v := range transition.State.Families {
		if v.ID == f.ID {
			nextF = v
		}
	}
	if nextF.LoginBinding == nil || nextF.LoginBinding.Match(b) != nil || !nextF.ExpiresAt.Equal(f.ExpiresAt) || !nextF.AuthenticatedAt.Equal(f.AuthenticatedAt) {
		return nil, loginstate.ErrStateInvalid
	}
	sessions := s.Sessions.Clone()
	tokens := s.Tokens.Clone()
	roots := append([]loginstate.SessionRoot(nil), s.SessionRoots...)
	froots := append([]loginstate.FamilyRoot(nil), s.FamilyRoots...)
	events := refreshAudit(transition.Events)
	for i := range froots {
		if froots[i].Binding == b {
			froots[i].Version++
			froots[i].Revoked = reuse
		}
	}
	if reuse {
		var evErr error
		var ev = events[:0:0]
		sessions, ev, evErr = session.NewMachine(func() time.Time { return now }).Revoke(sessions, b.SessionID, r.ActorID)
		if evErr != nil {
			return nil, evErr
		}
		events = append(events, ev...)
		for i := range roots {
			if roots[i].Binding == b {
				roots[i].Revoked = true
				roots[i].Version++
			}
		}
		for i := range tokens.Tokens {
			if tokens.Tokens[i].SessionID == b.SessionID {
				tokens.Tokens[i].Revoked = true
			}
		}
		tokens.Version++
	}
	if !reuse {
		found := false
		for i := range tokens.Tokens {
			t := &tokens.Tokens[i]
			if t.ID == "refresh/"+f.ID+"/"+token.ID && t.FamilyID == f.ID && t.SessionID == b.SessionID && !t.Revoked && !t.Consumed {
				t.Consumed = true
				found = true
			}
		}
		if !found {
			return nil, loginstate.ErrStateInvalid
		}
		tokens.Version++
	}
	guards := []loginstate.VersionGuard{}
	add := func(kind loginstate.AggregateKind, id string, v uint64) {
		guards = append(guards, loginstate.VersionGuard{Scope: s.Scope, Kind: kind, ID: id, Version: v, Exists: v != 0})
	}
	add(loginstate.AccountSecurity, AccountGuardID, sec.AccountVersion)
	add(loginstate.ClientPolicy, ClientPolicyGuardID(b.AppID, b.ClientID), sec.ClientPolicyVersion)
	add(loginstate.SessionAggregate, SessionsGuardID, s.Sessions.Version)
	add(loginstate.FamilyAggregate, FamiliesGuardID, s.Refresh.Version)
	add(loginstate.TokenAggregate, TokensGuardID, s.Tokens.Version)
	groups := []AdmissionGroupState{}
	if reuse {
		for _, rule := range s.Policy.Rules {
			if !matchesPlatform(rule, sr.PlatformClass) {
				continue
			}
			id := AdmissionGuardID(b.AppID, rule.ID)
			v := uint64(0)
			for _, g := range s.Groups {
				if g.ID == id {
					v = g.Version
				}
			}
			if v == math.MaxUint64 {
				return nil, loginstate.ErrStateInvalid
			}
			add(loginstate.AdmissionGroup, id, v)
			groups = append(groups, AdmissionGroupState{ID: id, Version: v + 1})
		}
	}
	end := now.Add(p.AccessTokenTTL)
	if end.After(deadline) {
		end = deadline
	}
	metadata := loginstate.PlanMetadata{SchemaVersion: 1, OperationID: r.OperationID, RequestFingerprint: r.RequestFingerprint, Kind: loginstate.Refresh, Scope: s.Scope, CreatedAt: now, ExpectedVersions: guards, ReadGuards: []loginstate.ReadGuard{{Binding: b, AccountEnabled: true, ClientEnabled: true, AppEnabled: true, CurrentAuthVersion: b.AuthVersion, NotAfter: end}}}
	if err := metadata.Validate(); err != nil {
		return nil, err
	}
	for i := range events {
		events[i].CorrelationID = r.OperationID
	}
	plan := Plan{Metadata: metadata, Changes: Changes{Sessions: &sessions, Refresh: &transition.State, Tokens: &tokens, SessionRoots: roots, FamilyRoots: froots, AdmissionGroups: groups}, AuditEvents: events}
	if reuse {
		return &RefreshCandidate{plan: plan, reuse: true}, nil
	}
	access := loginstate.Access{Profile: loginstate.UserSessionProfile, Binding: b, TokenID: r.TokenID, IssuedAt: now, NotBefore: now, ExpiresAt: end, AuthenticatedAt: f.AuthenticatedAt, Methods: append([]string(nil), f.AuthenticationMethods...), Assurance: f.AuthenticationAssurance, Scopes: scopes, Audience: audience}
	if err := access.Validate(); err != nil {
		return nil, err
	}
	return &RefreshCandidate{pair: &LoginCandidate{plan: plan, access: access, refreshPlaintext: transition.Plaintext}}, nil
}

func subset(requested, allowed []string) bool {
	if !uniqueIDs(requested) {
		return false
	}
	for _, v := range requested {
		found := false
		for _, a := range allowed {
			if a == v {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func FinalizeRefresh(c *RefreshCandidate, issued root.IssuedToken) (*FinalizedLogin, error) {
	if c == nil || c.reuse || c.pair == nil {
		return nil, loginstate.ErrStateInvalid
	}
	return finalizePair(c.pair.plan, c.pair.access, c.pair.refreshPlaintext, issued)
}

// Refresh executes exactly one attempt. On conflict the host must discard the
// candidate and reload; a consumed old token then requires a persisted reuse
// revocation. Never automatically retry unknown commits or return old secrets.
func Refresh(ctx context.Context, s RefreshSnapshot, r RefreshRequest, d LoginDependencies) (LoginTokens, error) {
	if d.Refresh == nil || d.Committer == nil || d.Issuer == nil || d.Clock == nil {
		return LoginTokens{}, sdkerr.ErrInvalidConfiguration
	}
	c, err := PlanRefresh(ctx, s, r, d.Refresh, d.Clock())
	if err != nil {
		return LoginTokens{}, err
	}
	return executeRefresh(ctx, c, d)
}

func RefreshWithClientVerifier(ctx context.Context, s RefreshSnapshot, r RefreshRequest, d LoginDependencies, client oauthflow.ClientDefinition, proof oauthflow.ClientAuthenticationInput, v oauthflow.ClientAuthenticationVerifier) (LoginTokens, error) {
	if d.Refresh == nil || d.Committer == nil || d.Issuer == nil || d.Clock == nil {
		return LoginTokens{}, sdkerr.ErrInvalidConfiguration
	}
	c, err := PlanRefreshWithClientVerifier(ctx, s, r, d.Refresh, client, proof, v, d.Clock())
	if err != nil {
		return LoginTokens{}, err
	}
	return executeRefresh(ctx, c, d)
}

func executeRefresh(ctx context.Context, c *RefreshCandidate, d LoginDependencies) (LoginTokens, error) {
	if c.reuse {
		if err := ValidateRefreshPlan(c.plan); err != nil {
			return LoginTokens{}, err
		}
		digest, err := DigestPlan(c.plan)
		if err != nil {
			return LoginTokens{}, err
		}
		receipt, err := d.Committer.CommitLifecycle(ctx, c.plan.Clone())
		if err != nil {
			return LoginTokens{}, err
		}
		if err := receipt.CheckPublication(c.plan.Metadata, digest); err != nil {
			return LoginTokens{}, err
		}
		return LoginTokens{}, loginstate.ErrReauthenticationRequired
	}
	req, err := LoginTokenRequest(c.pair)
	if err != nil {
		return LoginTokens{}, err
	}
	issued, err := d.Issuer.IssueToken(ctx, req)
	if err != nil {
		return LoginTokens{}, err
	}
	f, err := FinalizeRefresh(c, issued)
	if err != nil {
		return LoginTokens{}, err
	}
	return CommitAndPublishLogin(ctx, d.Committer, f)
}
