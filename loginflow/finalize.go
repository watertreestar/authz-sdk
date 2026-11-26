package loginflow

import (
	"context"
	"sync"

	root "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/jose"
	"github.com/watertreestar/authz-sdk/oidc"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

// FinalizedLogin holds response secrets in private, non-serialized memory. One
// attempt consumes the handle even on conflict/unknown result; never blind-retry.
type FinalizedLogin struct {
	mu                                sync.Mutex
	attempted                         bool
	plan                              Plan
	digest                            string
	accessPlaintext, refreshPlaintext string
}

func (f *FinalizedLogin) Plan() Plan {
	if f == nil {
		return Plan{}
	}
	return f.plan.Clone()
}
func (f *FinalizedLogin) Digest() string {
	if f == nil {
		return ""
	}
	return f.digest
}

// LoginTokenRequest projects the fixed signing candidate, never a caller's
// arbitrary TokenIdentity. The issuer must honor the prescribed jti and times.
func LoginTokenRequest(c *LoginCandidate) (root.TokenIssueRequest, error) {
	if c == nil || c.access.Validate() != nil {
		return root.TokenIssueRequest{}, loginstate.ErrStateInvalid
	}
	a, b := c.access, c.access.Binding
	return root.TokenIssueRequest{TTL: a.ExpiresAt.Sub(a.IssuedAt), Identity: root.TokenIdentity{Subject: authn.Principal{Type: authn.PrincipalUser, ID: b.SubjectID, TenantID: b.TenantID}, Issuer: b.Issuer, AppID: b.AppID, ClientID: b.ClientID, CredentialProfile: a.Profile, SessionID: b.SessionID, RefreshFamilyID: b.FamilyID, AuthenticationVersion: b.AuthVersion, TokenID: a.TokenID, IssuedAt: a.IssuedAt, NotBefore: a.NotBefore, ExpiresAt: a.ExpiresAt, AuthenticatedAt: a.AuthenticatedAt, AuthenticationMethods: append([]string(nil), a.Methods...), AuthenticationAssurance: a.Assurance, Scopes: append([]string(nil), a.Scopes...), Audience: append([]string(nil), a.Audience...)}}, nil
}

// FinalizeLogin checks the trusted issuer result and adds both token digests to
// the same non-secret atomic plan. It still does not permit publication.
func FinalizeLogin(c *LoginCandidate, issued root.IssuedToken) (*FinalizedLogin, error) {
	if c == nil || c.refreshPlaintext == "" {
		return nil, loginstate.ErrStateInvalid
	}
	return finalizePair(c.plan, c.access, c.refreshPlaintext, issued)
}

func finalizePair(plan Plan, access loginstate.Access, plaintext string, issued root.IssuedToken) (*FinalizedLogin, error) {
	tracked, err := jose.FinalizeUserAccess(access, issued)
	if err != nil {
		return nil, err
	}
	p := plan.Clone()
	a, b := tracked.Access, tracked.Access.Binding
	subject, err := oidc.PublicSubject(b.Issuer, b.TenantID, b.SubjectID)
	if err != nil {
		return nil, err
	}
	tokens, err := oidc.TrackToken(*p.Changes.Tokens, oidc.TokenRecord{ID: a.TokenID, Issuer: b.Issuer, TenantID: b.TenantID, ClientID: b.ClientID, AccountID: b.SubjectID, Subject: subject, SessionID: b.SessionID, FamilyID: b.FamilyID, Kind: oidc.AccessToken, Scopes: a.Scopes, Audience: a.Audience, IssuedAt: a.IssuedAt, NotBefore: a.NotBefore, ExpiresAt: a.ExpiresAt}, issued.Value)
	if err != nil {
		return nil, err
	}
	var familyEnd = a.ExpiresAt
	var tokenID string
	for _, f := range p.Changes.Refresh.Families {
		if f.ID == b.FamilyID {
			familyEnd = f.ExpiresAt
			for _, token := range f.Tokens {
				if token.Status == "current" {
					if tokenID != "" {
						return nil, loginstate.ErrStateInvalid
					}
					tokenID = token.ID
				}
			}
		}
	}
	if tokenID == "" {
		return nil, loginstate.ErrStateInvalid
	}
	// Namespaced ID prevents collisions between Access jti and opaque token IDs.
	tokens, err = oidc.TrackToken(tokens, oidc.TokenRecord{ID: "refresh/" + b.FamilyID + "/" + tokenID, Issuer: b.Issuer, TenantID: b.TenantID, ClientID: b.ClientID, AccountID: b.SubjectID, Subject: subject, SessionID: b.SessionID, FamilyID: b.FamilyID, Kind: oidc.RefreshToken, Scopes: a.Scopes, Audience: a.Audience, IssuedAt: a.IssuedAt, NotBefore: a.IssuedAt, ExpiresAt: familyEnd}, plaintext)
	if err != nil {
		return nil, err
	}
	p.Changes.Tokens = &tokens
	if err := validatePairPlan(p); err != nil {
		return nil, err
	}
	digest, err := DigestPlan(p)
	if err != nil {
		return nil, err
	}
	return &FinalizedLogin{plan: p, digest: digest, accessPlaintext: issued.Value, refreshPlaintext: plaintext}, nil
}

// LoginTokens is returned only after a fresh definite commit. Do not persist,
// log, serialize into events or cache this response for idempotent replay.
type LoginTokens struct{ AccessToken, RefreshToken string }

func CommitAndPublishLogin(ctx context.Context, committer Committer, f *FinalizedLogin) (LoginTokens, error) {
	if committer == nil || f == nil {
		return LoginTokens{}, sdkerr.ErrInvalidConfiguration
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.attempted {
		return LoginTokens{}, loginstate.ErrReauthenticationRequired
	}
	f.attempted = true
	defer func() { f.accessPlaintext = ""; f.refreshPlaintext = "" }()
	receipt, err := committer.CommitLifecycle(ctx, f.plan.Clone())
	if err != nil {
		return LoginTokens{}, err
	}
	if err := receipt.CheckPublication(f.plan.Metadata, f.digest); err != nil {
		return LoginTokens{}, err
	}
	return LoginTokens{AccessToken: f.accessPlaintext, RefreshToken: f.refreshPlaintext}, nil
}

// Login executes one candidate attempt only. Snapshot loading, authoritative
// proof creation, retries and reconciliation of unknown commits belong to host.
func Login(ctx context.Context, s LoginSnapshot, r LoginRequest, machine LoginDependencies) (LoginTokens, error) {
	if machine.Issuer == nil || machine.Committer == nil || machine.Refresh == nil || machine.Clock == nil {
		return LoginTokens{}, sdkerr.ErrInvalidConfiguration
	}
	c, err := PlanLogin(ctx, s, r, machine.Refresh, machine.Clock())
	if err != nil {
		return LoginTokens{}, err
	}
	req, err := LoginTokenRequest(c)
	if err != nil {
		return LoginTokens{}, err
	}
	issued, err := machine.Issuer.IssueToken(ctx, req)
	if err != nil {
		return LoginTokens{}, err
	}
	f, err := FinalizeLogin(c, issued)
	if err != nil {
		return LoginTokens{}, err
	}
	return CommitAndPublishLogin(ctx, machine.Committer, f)
}
