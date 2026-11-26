package loginflow

import (
	"context"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/credential/refresh"
	"github.com/watertreestar/authz-sdk/oauthflow"
)

const OAuthGuardID = "oauth"

// OAuthLoginRequest carries raw code/PKCE material only in request memory.
// PlatformClass is trusted Client registration mapping. AuthorizationCode.AuthenticationVersion MUST be the
// version captured at original authentication, not the current account version;
// otherwise an old code could bypass a password-reset/global-logout barrier.
type OAuthLoginRequest struct {
	Login         LoginRequest
	Exchange      oauthflow.CodeExchangeRequest
	PlatformClass string
}

// PlanOAuthLogin consumes the existing OAuth code in the SAME plan as login.
// OAuth state must be a complete coherent snapshot, committed under OAuthGuardID.
// Confidential clients use the trusted verifier; public clients still use PKCE.
func PlanOAuthLogin(ctx context.Context, s LoginSnapshot, state oauthflow.State, r OAuthLoginRequest, m *refresh.Machine, proof oauthflow.ClientAuthenticationInput, v oauthflow.ClientAuthenticationVerifier, now time.Time) (*LoginCandidate, error) {
	if r.Exchange.TenantID != s.Scope.TenantID || r.Exchange.ClientID != s.Security.ClientID || !canonicalID(r.PlatformClass) {
		return nil, loginstate.ErrBindingInvalid
	}
	machine := oauthflow.NewMachine(oauthflow.WithClock(func() time.Time { return now }))
	var client oauthflow.ClientDefinition
	for _, c := range state.Clients {
		if c.ID == r.Exchange.ClientID {
			client = c
		}
	}
	if client.AppID != s.Security.AppID {
		return nil, loginstate.ErrBindingInvalid
	}
	var next oauthflow.State
	var intent oauthflow.TokenIssueIntent
	var err error
	if client.Type == oauthflow.ClientConfidential {
		next, intent, _, err = machine.ExchangeAuthorizationCodeWithVerifier(ctx, state, r.Exchange, proof, v, r.Login.ActorID)
	} else {
		next, intent, _, err = machine.ExchangeAuthorizationCode(state, r.Exchange, r.Login.ActorID)
	}
	if err != nil {
		return nil, err
	}
	if intent.SubjectID != s.Scope.SubjectID || intent.TenantID != s.Scope.TenantID {
		return nil, loginstate.ErrBindingInvalid
	}
	var code oauthflow.AuthorizationCode
	for _, c := range next.Codes {
		if c.ID == intent.AuthorizationID {
			code = c
		}
	}
	if client.Type == oauthflow.ClientPublic && (code.CodeChallengeMethod != oauthflow.PKCEMethodS256 || code.CodeChallenge == "") {
		return nil, loginstate.ErrBindingInvalid
	}
	if code.AuthenticationVersion == 0 || code.AuthenticationVersion != s.Security.AuthVersion {
		return nil, loginstate.ErrVersionStale
	}
	// Code and consent must still be valid at COMMIT, not just planning.
	expiry := code.ExpiresAt
	for _, c := range state.Consents {
		if c.ID == intent.ConsentID && c.ExpiresAt.Before(expiry) {
			expiry = c.ExpiresAt
		}
	}
	s.Proof = LoginProof{ID: "oauth/" + code.ID, Scope: s.Scope, AppID: client.AppID, ClientID: client.ID, PlatformClass: r.PlatformClass, Version: 1, AuthVersion: code.AuthenticationVersion, ExpiresAt: expiry, AuthenticatedAt: intent.AuthenticatedAt, Methods: intent.AuthenticationMethods, Assurance: intent.AuthenticationAssurance, Scopes: intent.Scopes, Audience: intent.Audiences}
	candidate, err := PlanLogin(ctx, s, r.Login, m, now)
	if err != nil {
		return nil, err
	}
	p := &candidate.plan
	guards := p.Metadata.ExpectedVersions[:0]
	for _, g := range p.Metadata.ExpectedVersions {
		if g.Kind != loginstate.AuthorizationProof {
			guards = append(guards, g)
		}
	}
	p.Metadata.ExpectedVersions = append(guards, loginstate.VersionGuard{Scope: s.Scope, Kind: loginstate.OAuthAggregate, ID: OAuthGuardID, Exists: state.Version != 0, Version: state.Version})
	p.Changes.LoginProofs = nil
	p.Changes.OAuth = &next
	p.AuditEvents = append(p.AuditEvents, audit.Event{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryAuthentication, Action: "oauth.authorization_code_consumed", Outcome: audit.OutcomeSuccess, TenantID: s.Scope.TenantID, AppID: client.AppID, CredentialID: code.ID, CorrelationID: r.Login.OperationID, Actor: audit.Identity{ID: r.Login.ActorID, TenantID: s.Scope.TenantID}, At: now, StateVersion: next.Version})
	return candidate, nil
}
