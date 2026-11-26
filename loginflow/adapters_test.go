package loginflow

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/oauthflow"
	"github.com/watertreestar/authz-sdk/oidc"
)

func confidential(s RefreshSnapshot) (RefreshSnapshot, oauthflow.ClientDefinition) {
	s.ClientType = "confidential"
	return s, oauthflow.ClientDefinition{ID: "ios", TenantID: "tenant", AppID: "bank", Version: 1, Type: oauthflow.ClientConfidential, Status: oauthflow.ClientActive, GrantTypes: []oauthflow.GrantType{oauthflow.GrantRefreshToken}, AuthenticationMethods: []oauthflow.ClientAuthenticationMethod{oauthflow.AuthMethodPrivateKeyJWT}}
}
func TestConfidentialRefreshRequiresTrustedFreshClientProof(t *testing.T) {
	h, m, issuer, old, now := loggedIn(t)
	s, client := confidential(refreshState(h))
	h.clientVersions[client.ID] = client.Version
	input := oauthflow.ClientAuthenticationInput{Method: oauthflow.AuthMethodPrivateKeyJWT, Credential: "assertion"}
	verifier := oauthflow.ClientAuthenticationVerifierFunc(func(_ context.Context, c oauthflow.ClientDefinition, p oauthflow.ClientAuthenticationInput) (oauthflow.ClientAuthenticationEvidence, error) {
		return oauthflow.ClientAuthenticationEvidence{ClientID: c.ID, Method: p.Method, VerificationID: "consumed-jti", VerifiedAt: now}, nil
	})
	if _, err := PlanRefresh(context.Background(), s, refreshRequest(old.RefreshToken, 2), m, now); err == nil {
		t.Fatal("public bypass")
	}
	if _, err := PlanRefreshWithClientVerifier(context.Background(), s, refreshRequest(old.RefreshToken, 2), m, client, input, nil, now); err == nil {
		t.Fatal("missing verifier")
	}
	bad := oauthflow.ClientAuthenticationVerifierFunc(func(context.Context, oauthflow.ClientDefinition, oauthflow.ClientAuthenticationInput) (oauthflow.ClientAuthenticationEvidence, error) {
		return oauthflow.ClientAuthenticationEvidence{ClientID: "foreign", Method: input.Method, VerificationID: "jti", VerifiedAt: now}, nil
	})
	if _, err := PlanRefreshWithClientVerifier(context.Background(), s, refreshRequest(old.RefreshToken, 2), m, client, input, bad, now); err == nil {
		t.Fatal("mismatched proof")
	}
	tokens, err := RefreshWithClientVerifier(context.Background(), s, refreshRequest(old.RefreshToken, 3), refreshDependencies(h, m, issuer, now), client, input, verifier)
	if err != nil || tokens.RefreshToken == "" {
		t.Fatal(err)
	}
}

type refreshSourceFunc func(context.Context, oidc.Caller, string) (RefreshSnapshot, error)

func (f refreshSourceFunc) LoadRefreshIntrospection(ctx context.Context, c oidc.Caller, raw string) (RefreshSnapshot, error) {
	return f(ctx, c, raw)
}

type introspectionAuth struct{}

func (introspectionAuth) Authorize(_ context.Context, c oidc.Caller, _ oidc.Operation) error {
	if c.ClientID != "ios" || c.TenantID != "tenant" {
		return oidc.ErrDenied
	}
	return nil
}
func TestRefreshIntrospectionSecretConsumptionAndOutage(t *testing.T) {
	h, m, issuer, old, now := loggedIn(t)
	outage := false
	i := RefreshIntrospector{Machine: m, Authorizer: introspectionAuth{}, Clock: func() time.Time { return now }, Source: refreshSourceFunc(func(context.Context, oidc.Caller, string) (RefreshSnapshot, error) {
		if outage {
			return RefreshSnapshot{}, errors.New("store failed")
		}
		return refreshState(h), nil
	})}
	caller := oidc.Caller{ClientID: "ios", TenantID: "tenant"}
	info, err := i.Introspect(context.Background(), caller, old.RefreshToken)
	if err != nil || !info.Active {
		t.Fatal(info, err)
	}
	if v, err := i.Introspect(context.Background(), caller, old.RefreshToken+"x"); err != nil || v.Active {
		t.Fatal("forged secret active")
	}
	if _, err := i.Introspect(context.Background(), oidc.Caller{ClientID: "other", TenantID: "tenant"}, old.RefreshToken); err == nil {
		t.Fatal("caller bypass")
	}
	next, err := Refresh(context.Background(), refreshState(h), refreshRequest(old.RefreshToken, 2), refreshDependencies(h, m, issuer, now))
	if err != nil {
		t.Fatal(err)
	}
	if v, err := i.Introspect(context.Background(), caller, old.RefreshToken); err != nil || v.Active {
		t.Fatal("consumed active")
	}
	if v, err := i.Introspect(context.Background(), caller, next.RefreshToken); err != nil || !v.Active {
		t.Fatal("current inactive", err)
	}
	outage = true
	if _, err := i.Introspect(context.Background(), caller, next.RefreshToken); !errors.Is(err, loginstate.ErrUnavailable) {
		t.Fatal("outage hidden", err)
	}
}

func oauthFixture(t *testing.T) (oauthflow.State, oauthflow.CodeExchangeRequest) {
	t.Helper()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
	sum := sha256.Sum256([]byte(verifier))
	codeHash := sha256.Sum256([]byte("code-secret"))
	state := oauthflow.State{Version: 1, Clients: []oauthflow.ClientDefinition{{ID: "ios", TenantID: "tenant", AppID: "bank", Type: oauthflow.ClientPublic, Status: oauthflow.ClientActive, AuthenticationMethods: []oauthflow.ClientAuthenticationMethod{oauthflow.AuthMethodNone}}}, Consents: []oauthflow.Consent{{ID: "consent", TenantID: "tenant", ClientID: "ios", SubjectID: "alice", Status: oauthflow.ConsentApproved, GrantedScopes: []string{"read"}, GrantedAudiences: []string{"api"}, ExpiresAt: now.Add(time.Hour)}}, Codes: []oauthflow.AuthorizationCode{{ID: "code", TenantID: "tenant", ClientID: "ios", SubjectID: "alice", ConsentID: "consent", RedirectURI: "app://callback", CodeDigest: base64.RawURLEncoding.EncodeToString(codeHash[:]), CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), CodeChallengeMethod: "S256", Status: oauthflow.CodeIssued, Version: 1, Scopes: []string{"read"}, Audiences: []string{"api"}, AuthenticatedAt: now, AuthenticationMethods: []string{"password"}, AuthenticationAssurance: 1, AuthenticationVersion: 1, ExpiresAt: now.Add(time.Minute)}}}
	return state, oauthflow.CodeExchangeRequest{ExpectedStateVersion: 1, TenantID: "tenant", ClientID: "ios", RedirectURI: "app://callback", Code: "code-secret", CodeVerifier: verifier, AuthenticationMethod: oauthflow.AuthMethodNone}
}
func TestOAuthCodeAndLoginAtomicCommitRollbackAndReplay(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "commit", true: "rollback"}[fail], func(t *testing.T) {
			s, m, issuer, _, now := fixture(t)
			state, exchange := oauthFixture(t)
			h := newHost(s, now)
			h.oauth = state
			h.failEvents = fail
			r := OAuthLoginRequest{Login: request(2), Exchange: exchange, PlatformClass: "ios"}
			c, err := PlanOAuthLogin(context.Background(), s, state, r, m, oauthflow.ClientAuthenticationInput{}, nil, now)
			if err != nil {
				t.Fatal(err)
			}
			req, _ := LoginTokenRequest(c)
			issued, err := issuer.IssueToken(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			f, err := FinalizeLogin(c, issued)
			if err != nil {
				t.Fatal(err)
			}
			tokens, err := CommitAndPublishLogin(context.Background(), h, f)
			if fail {
				if err == nil || tokens != (LoginTokens{}) || h.oauth.Codes[0].Status != oauthflow.CodeIssued || len(h.state.SessionRoots) != 0 {
					t.Fatal("partial code commit")
				}
				return
			}
			if err != nil || h.oauth.Codes[0].Status != oauthflow.CodeConsumed || len(h.state.SessionRoots) != 1 {
				t.Fatal("code not atomic", err)
			}
			exchange.ExpectedStateVersion = h.oauth.Version
			r.Exchange = exchange
			if _, err := PlanOAuthLogin(context.Background(), h.load("proof"), h.oauth, r, m, oauthflow.ClientAuthenticationInput{}, nil, now); err == nil {
				t.Fatal("code replay accepted")
			}
		})
	}
}
