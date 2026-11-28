package loginflow

import (
	"context"
	"time"

	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/oauthflow"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

// AccountSystem is implemented by accountsystem.System. Validation must reject
// foreign namespaces; it must not relabel a principal as a local account.
type AccountSystem interface {
	LocalID(authn.Principal) (string, error)
}

// SnapshotQuery identifies the login namespace to load.
// ProofID is empty for refresh and revocation.
// When ClientID is empty (administrative revocation), the host loads the
// target subject's account security header and session/family/token aggregates
// without filtering by the administrator's client identity.
type SnapshotQuery struct {
	Scope                    loginstate.Scope
	AppID, ClientID, ProofID string
}

// ServiceSnapshot is authoritative host data. ClientType and the confidential
// client registration must not be populated from unverified request input.
type ServiceSnapshot struct {
	State      LoginSnapshot
	ClientType string
	Client     oauthflow.ClientDefinition // needed only by RefreshWithClientVerifier
}

// SnapshotProvider loads coherent login state for SnapshotQuery.
// For administrative revocation queries (ClientID == ""), only the target
// subject's account security header and session/family/token/group aggregates
// are required; Security.AppID and Security.ClientID need not match the
// administrator's Service configuration.
type SnapshotProvider interface {
	LoadLoginState(context.Context, SnapshotQuery) (ServiceSnapshot, error)
}
type SnapshotProviderFunc func(context.Context, SnapshotQuery) (ServiceSnapshot, error)

func (f SnapshotProviderFunc) LoadLoginState(ctx context.Context, q SnapshotQuery) (ServiceSnapshot, error) {
	return f(ctx, q)
}

// RevocationAuthorityProvider applies host route/step-up policy. Its versioned
// authority is rechecked inside CommitLifecycle, including for idempotent replay.
type RevocationAuthorityProvider interface {
	AuthorizeRevocation(context.Context, authn.SecurityContext, RevocationIntent) (RevocationAuthority, error)
}
type RevocationAuthorityProviderFunc func(context.Context, authn.SecurityContext, RevocationIntent) (RevocationAuthority, error)

func (f RevocationAuthorityProviderFunc) AuthorizeRevocation(ctx context.Context, s authn.SecurityContext, i RevocationIntent) (RevocationAuthority, error) {
	return f(ctx, s, i)
}

type ServiceConfig struct {
	AccountSystem           AccountSystem
	Issuer, AppID, ClientID string
	Dependencies            LoginDependencies
	Snapshots               SnapshotProvider
	Sessions                SessionCatalogProvider
	Authorities             RevocationAuthorityProvider
}

// Service binds a single account system/app/client to the existing transactional
// lifecycle. Providers own storage and authorization. Service never retries a
// failed commit or publishes secrets after a conflict/unknown outcome.
type Service struct{ config ServiceConfig }

func NewService(c ServiceConfig) (*Service, error) {
	if c.AccountSystem == nil || !canonicalID(c.Issuer) || !canonicalID(c.AppID) || !canonicalID(c.ClientID) || c.Snapshots == nil || c.Dependencies.Issuer == nil || c.Dependencies.Refresh == nil || c.Dependencies.Committer == nil || c.Dependencies.Clock == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	return &Service{config: c}, nil
}

// Login consumes an internal proof created AFTER credential verification. The
// principal and proof ID are host routing facts, never a substitute for proof.
func (s *Service) Login(ctx context.Context, principal authn.Principal, proofID string, r LoginRequest) (LoginTokens, error) {
	if !canonicalID(proofID) {
		return LoginTokens{}, sdkerr.ErrInvalidArgument
	}
	snapshot, err := s.load(ctx, principal, proofID)
	if err != nil {
		return LoginTokens{}, err
	}
	if snapshot.State.Proof.ID != proofID {
		return LoginTokens{}, loginstate.ErrBindingInvalid
	}
	if r.ActorID != "" && r.ActorID != principal.ID {
		return LoginTokens{}, loginstate.ErrBindingInvalid
	}
	r.ActorID = principal.ID
	return Login(ctx, snapshot.State, r, s.config.Dependencies)
}

// Refresh accepts a host-resolved subject routing hint; the refresh machine
// still verifies the actual secret and its exact owner before any mutation.
// Confidential clients must use RefreshWithClientVerifier.
func (s *Service) Refresh(ctx context.Context, principal authn.Principal, r RefreshRequest) (LoginTokens, error) {
	snapshot, err := s.load(ctx, principal, "")
	if err != nil {
		return LoginTokens{}, err
	}
	if err := s.bindRefresh(principal, &r); err != nil {
		return LoginTokens{}, err
	}
	return Refresh(ctx, RefreshSnapshot{State: snapshot.State, ClientType: snapshot.ClientType}, r, s.config.Dependencies)
}

func (s *Service) RefreshWithClientVerifier(ctx context.Context, principal authn.Principal, r RefreshRequest, proof oauthflow.ClientAuthenticationInput, verifier oauthflow.ClientAuthenticationVerifier) (LoginTokens, error) {
	snapshot, err := s.load(ctx, principal, "")
	if err != nil {
		return LoginTokens{}, err
	}
	if err := s.bindRefresh(principal, &r); err != nil {
		return LoginTokens{}, err
	}
	return RefreshWithClientVerifier(ctx, RefreshSnapshot{State: snapshot.State, ClientType: snapshot.ClientType}, r, s.config.Dependencies, snapshot.Client, proof, verifier)
}

// Sessions lists this app's terminals for an already authenticated strict user
// session. SecurityContext must come from authentication in this request.
func (s *Service) Sessions(ctx context.Context, security authn.SecurityContext, q SessionQuery) (SessionPage, error) {
	return s.querySessions(ctx, security, q, false)
}

// AllSessions lists terminals across all apps (or filtered by q.AppID) for an
// already authenticated strict user session of this internal account. The
// current authenticated session must still be active and is marked Current.
func (s *Service) AllSessions(ctx context.Context, security authn.SecurityContext, q SessionQuery) (SessionPage, error) {
	return s.querySessions(ctx, security, q, true)
}

func (s *Service) querySessions(ctx context.Context, security authn.SecurityContext, q SessionQuery, allowCrossApp bool) (SessionPage, error) {
	now, err := s.checkedTime(security)
	if err != nil {
		return SessionPage{}, err
	}
	if s.config.Sessions == nil {
		return SessionPage{}, sdkerr.ErrInvalidConfiguration
	}
	b := security.Credential.Lifecycle.Binding
	if (!allowCrossApp && q.AppID != "" && q.AppID != s.config.AppID) || (q.CurrentSessionID != "" && q.CurrentSessionID != b.SessionID) {
		return SessionPage{}, loginstate.ErrBindingInvalid
	}
	catalog, err := s.config.Sessions.LoadSessionCatalog(ctx, b.Scope())
	if err != nil {
		return SessionPage{}, err
	}
	if catalog.Scope != b.Scope() {
		return SessionPage{}, loginstate.ErrBindingInvalid
	}
	if !allowCrossApp {
		q.AppID = s.config.AppID
	}
	q.CurrentSessionID = b.SessionID
	page, err := QuerySessions(catalog, q, now)
	if err != nil {
		return SessionPage{}, err
	}
	for _, entry := range catalog.Entries {
		if entry.Session.Binding == b {
			view, err := projectSession(b.Scope(), entry, now)
			if err == nil && view.Status == SessionActive {
				return page, nil
			}
		}
	}
	return SessionPage{}, loginstate.ErrSessionInactive
}

func (s *Service) Logout(ctx context.Context, security authn.SecurityContext, r RevokeRequest) error {
	return s.RevokeSession(ctx, security, security.Credential.SessionID, r)
}

func (s *Service) RevokeSession(ctx context.Context, security authn.SecurityContext, sessionID string, r RevokeRequest) error {
	return s.revoke(ctx, security, r, RevocationIntent{Kind: loginstate.RevokeSession, SessionID: sessionID})
}

// RevokeApp revokes all active sessions of the authenticated account in appID,
// preserving sessions in other apps and without advancing AuthVersion.
func (s *Service) RevokeApp(ctx context.Context, security authn.SecurityContext, appID string, r RevokeRequest) error {
	if !canonicalID(appID) {
		return loginstate.ErrStateInvalid
	}
	return s.revoke(ctx, security, r, RevocationIntent{Kind: loginstate.RevokeApp, AppID: appID})
}

// LogoutOthers retains the authenticated session, never a client-chosen ID.
func (s *Service) LogoutOthers(ctx context.Context, security authn.SecurityContext, r RevokeRequest) error {
	return s.revoke(ctx, security, r, RevocationIntent{Kind: loginstate.RevokeOthers, KeepSessionID: security.Credential.SessionID})
}

// LogoutAllOthers retains the authenticated session and atomically revokes
// every other session of this internal account across all apps without
// advancing AuthVersion or freezing the account.
func (s *Service) LogoutAllOthers(ctx context.Context, security authn.SecurityContext, r RevokeRequest) error {
	return s.revoke(ctx, security, r, RevocationIntent{Kind: loginstate.RevokeAllOthers, KeepSessionID: security.Credential.SessionID})
}

// LogoutAll revokes this internal subject across ALL apps and advances its
// authentication version. It does not freeze the account or affect another
// account system's subject, even if the local user IDs are equal.
func (s *Service) LogoutAll(ctx context.Context, security authn.SecurityContext, r RevokeRequest) error {
	return s.revoke(ctx, security, r, RevocationIntent{Kind: loginstate.RevokeSubject})
}

// RevokeUserSession revokes a specific session of target in appID on behalf of
// an authenticated administrator. Requires RevocationAuthority with Manage=true.
func (s *Service) RevokeUserSession(ctx context.Context, security authn.SecurityContext, target authn.Principal, appID, sessionID string, r RevokeRequest) error {
	if !canonicalID(appID) || !canonicalID(sessionID) {
		return loginstate.ErrStateInvalid
	}
	return s.revokeAsAdmin(ctx, security, target, r, RevocationIntent{Kind: loginstate.RevokeSession, AppID: appID, SessionID: sessionID})
}

// RevokeUserApp revokes all sessions of target in appID (leaving other apps
// intact) on behalf of an authenticated administrator. Requires Manage=true.
func (s *Service) RevokeUserApp(ctx context.Context, security authn.SecurityContext, target authn.Principal, appID string, r RevokeRequest) error {
	if !canonicalID(appID) {
		return loginstate.ErrStateInvalid
	}
	return s.revokeAsAdmin(ctx, security, target, r, RevocationIntent{Kind: loginstate.RevokeApp, AppID: appID})
}

// RevokeUserAll revokes all sessions of target across every app and advances
// target's AuthVersion (and freezes target when r.Freeze is true). Requires
// RevocationAuthority with Manage=true.
func (s *Service) RevokeUserAll(ctx context.Context, security authn.SecurityContext, target authn.Principal, r RevokeSubjectRequest) error {
	return s.revokeAsAdmin(ctx, security, target, r.RevokeRequest, RevocationIntent{Kind: loginstate.RevokeSubject, Freeze: r.Freeze})
}

func (s *Service) revoke(ctx context.Context, security authn.SecurityContext, r RevokeRequest, intent RevocationIntent) error {
	now, err := s.checkedTime(security)
	if err != nil {
		return err
	}
	if s.config.Authorities == nil {
		return sdkerr.ErrInvalidConfiguration
	}
	b := security.Credential.Lifecycle.Binding
	intent.Target, intent.Actor, intent.Reason = b.Scope(), b.Scope(), r.Reason
	if intent.Kind != loginstate.RevokeSubject && intent.Kind != loginstate.RevokeApp {
		intent.AppID = s.config.AppID
	}
	a, err := s.config.Authorities.AuthorizeRevocation(ctx, security.Clone(), intent)
	if err != nil {
		return err
	}
	if a.Actor != b.Scope() || a.Target != b.Scope() || !a.Self {
		return loginstate.ErrBindingInvalid
	}
	snapshot, err := s.load(ctx, security.Principal, "")
	if err != nil {
		return err
	}
	var p Plan
	switch intent.Kind {
	case loginstate.RevokeSession:
		p, err = PlanRevokeSession(snapshot.State, RevokeSessionRequest{RevokeRequest: r, AppID: intent.AppID, SessionID: intent.SessionID}, a, now)
	case loginstate.RevokeApp:
		p, err = PlanRevokeApp(snapshot.State, RevokeAppRequest{RevokeRequest: r, AppID: intent.AppID}, a, now)
	case loginstate.RevokeOthers:
		p, err = PlanRevokeOthers(snapshot.State, RevokeOthersRequest{RevokeRequest: r, AppID: intent.AppID, KeepSessionID: intent.KeepSessionID}, a, now)
	case loginstate.RevokeAllOthers:
		p, err = PlanRevokeAllOthers(snapshot.State, RevokeAllOthersRequest{RevokeRequest: r, AppID: intent.AppID, KeepSessionID: intent.KeepSessionID}, a, now)
	case loginstate.RevokeSubject:
		p, err = PlanRevokeSubject(snapshot.State, RevokeSubjectRequest{RevokeRequest: r}, a, now)
	default:
		return sdkerr.ErrInvalidArgument
	}
	if err != nil {
		return err
	}
	return CommitRevocation(ctx, s.config.Dependencies.Committer, p)
}

func (s *Service) revokeAsAdmin(ctx context.Context, security authn.SecurityContext, target authn.Principal, r RevokeRequest, intent RevocationIntent) error {
	now, err := s.checkedTime(security)
	if err != nil {
		return err
	}
	if s.config.Authorities == nil {
		return sdkerr.ErrInvalidConfiguration
	}
	actorScope := security.Credential.Lifecycle.Binding.Scope()
	targetScope, err := s.scope(target)
	if err != nil {
		return err
	}
	if targetScope.Issuer != actorScope.Issuer || targetScope.TenantID != actorScope.TenantID {
		return loginstate.ErrBindingInvalid
	}
	intent.Target, intent.Actor, intent.Reason = targetScope, actorScope, r.Reason
	a, err := s.config.Authorities.AuthorizeRevocation(ctx, security.Clone(), intent)
	if err != nil {
		return err
	}
	// Administrative revocation MUST be explicitly authorized with Manage=true;
	// Self alone may never bypass management authorization.
	if !a.Manage || a.Actor != actorScope || a.Target != targetScope {
		return loginstate.ErrBindingInvalid
	}
	snapshot, err := s.loadForAdmin(ctx, target, intent.AppID)
	if err != nil {
		return err
	}
	var p Plan
	switch intent.Kind {
	case loginstate.RevokeSession:
		p, err = PlanRevokeSession(snapshot.State, RevokeSessionRequest{RevokeRequest: r, AppID: intent.AppID, SessionID: intent.SessionID}, a, now)
	case loginstate.RevokeApp:
		p, err = PlanRevokeApp(snapshot.State, RevokeAppRequest{RevokeRequest: r, AppID: intent.AppID}, a, now)
	case loginstate.RevokeSubject:
		p, err = PlanRevokeSubject(snapshot.State, RevokeSubjectRequest{RevokeRequest: r, Freeze: intent.Freeze}, a, now)
	default:
		return sdkerr.ErrInvalidArgument
	}
	if err != nil {
		return err
	}
	return CommitRevocation(ctx, s.config.Dependencies.Committer, p)
}

func (s *Service) scope(p authn.Principal) (loginstate.Scope, error) {
	if s == nil {
		return loginstate.Scope{}, sdkerr.ErrInvalidConfiguration
	}
	if p.Type != authn.PrincipalUser || p.Actor != nil {
		return loginstate.Scope{}, loginstate.ErrBindingInvalid
	}
	if _, err := s.config.AccountSystem.LocalID(p); err != nil {
		return loginstate.Scope{}, err
	}
	scope := loginstate.Scope{Issuer: s.config.Issuer, TenantID: p.TenantID, SubjectID: p.ID}
	if err := scope.Validate(); err != nil {
		return loginstate.Scope{}, err
	}
	return scope, nil
}

func (s *Service) load(ctx context.Context, p authn.Principal, proofID string) (ServiceSnapshot, error) {
	scope, err := s.scope(p)
	if err != nil {
		return ServiceSnapshot{}, err
	}
	q := SnapshotQuery{Scope: scope, AppID: s.config.AppID, ClientID: s.config.ClientID, ProofID: proofID}
	result, err := s.config.Snapshots.LoadLoginState(ctx, q)
	if err != nil {
		return ServiceSnapshot{}, err
	}
	if result.State.Scope != scope || result.State.Security.Scope != scope || result.State.Security.AppID != q.AppID || result.State.Security.ClientID != q.ClientID {
		return ServiceSnapshot{}, loginstate.ErrBindingInvalid
	}
	return result, nil
}

func (s *Service) loadForAdmin(ctx context.Context, p authn.Principal, appID string) (ServiceSnapshot, error) {
	scope, err := s.scope(p)
	if err != nil {
		return ServiceSnapshot{}, err
	}
	q := SnapshotQuery{Scope: scope, AppID: appID}
	result, err := s.config.Snapshots.LoadLoginState(ctx, q)
	if err != nil {
		return ServiceSnapshot{}, err
	}
	if result.State.Scope != scope || result.State.Security.Scope != scope {
		return ServiceSnapshot{}, loginstate.ErrBindingInvalid
	}
	if appID != "" && result.State.Security.AppID != "" && result.State.Security.AppID != appID {
		return ServiceSnapshot{}, loginstate.ErrBindingInvalid
	}
	return result, nil
}

func (s *Service) bindRefresh(p authn.Principal, r *RefreshRequest) error {
	if (r.ClientID != "" && r.ClientID != s.config.ClientID) || (r.ActorID != "" && r.ActorID != p.ID) {
		return loginstate.ErrBindingInvalid
	}
	r.ClientID, r.ActorID = s.config.ClientID, p.ID
	return nil
}

func (s *Service) checkedTime(security authn.SecurityContext) (time.Time, error) {
	scope, err := s.scope(security.Principal)
	if err != nil {
		return time.Time{}, err
	}
	c, e := security.Credential, security.Credential.Lifecycle
	now := s.config.Dependencies.Clock()
	if now.IsZero() || e == nil || c.CredentialProfile != loginstate.UserSessionProfile || e.Binding.Validate() != nil || e.Binding.Scope() != scope || e.Binding.AppID != s.config.AppID || e.Binding.ClientID != s.config.ClientID || c.Issuer != scope.Issuer || c.AppID != e.Binding.AppID || c.ClientID != e.Binding.ClientID || c.SessionID != e.Binding.SessionID || c.RefreshFamilyID != e.Binding.FamilyID || !canonicalID(c.TokenID) || e.CheckedAt.IsZero() || e.CheckedAt.After(now) || e.AccountVersion == 0 || e.ClientPolicyVersion == 0 || e.SessionVersion == 0 || e.FamilyVersion == 0 || e.TokenVersion == 0 {
		return time.Time{}, loginstate.ErrBindingInvalid
	}
	for _, deadline := range []time.Time{c.ExpiresAt, e.SessionDeadline, e.FamilyDeadline} {
		if deadline.IsZero() || !now.Before(deadline) {
			return time.Time{}, loginstate.ErrSessionInactive
		}
	}
	if !e.IdleDeadline.IsZero() && !now.Before(e.IdleDeadline) {
		return time.Time{}, loginstate.ErrSessionInactive
	}
	return now, nil
}
