package loginflow

import (
	"context"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/oauthflow"
)

func TestOAuthLoginRejectsPreBarrierCodeAndStaleCandidate(t *testing.T) {
	s, m, issuer, _, now := fixture(t)
	state, exchange := oauthFixture(t)
	req := OAuthLoginRequest{Login: request(2), Exchange: exchange, PlatformClass: "ios"}
	stale := s
	stale.Security.AuthVersion = 2
	if _, err := PlanOAuthLogin(context.Background(), stale, state, req, m, oauthflow.ClientAuthenticationInput{}, nil, now); err == nil {
		t.Fatal("old code elevated to current account version")
	}
	a, err := PlanOAuthLogin(context.Background(), s, state, req, m, oauthflow.ClientAuthenticationInput{}, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	b, err := PlanOAuthLogin(context.Background(), s, state, OAuthLoginRequest{Login: request(3), Exchange: exchange, PlatformClass: "ios"}, m, oauthflow.ClientAuthenticationInput{}, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	h := newHost(s, now)
	h.oauth = state
	finish := func(c *LoginCandidate) *FinalizedLogin {
		r, _ := LoginTokenRequest(c)
		signed, e := issuer.IssueToken(context.Background(), r)
		if e != nil {
			t.Fatal(e)
		}
		f, e := FinalizeLogin(c, signed)
		if e != nil {
			t.Fatal(e)
		}
		return f
	}
	fa, fb := finish(a), finish(b)
	if _, err := CommitAndPublishLogin(context.Background(), h, fa); err != nil {
		t.Fatal(err)
	}
	if tokens, err := CommitAndPublishLogin(context.Background(), h, fb); err == nil || tokens != (LoginTokens{}) {
		t.Fatal("second code candidate committed")
	}
}

func TestConfidentialProofFreshnessAndRegistrationCAS(t *testing.T) {
	h, m, issuer, old, now := loggedIn(t)
	s, client := confidential(refreshState(h))
	h.clientVersions[client.ID] = client.Version
	input := oauthflow.ClientAuthenticationInput{Method: oauthflow.AuthMethodPrivateKeyJWT}
	v := oauthflow.ClientAuthenticationVerifierFunc(func(context.Context, oauthflow.ClientDefinition, oauthflow.ClientAuthenticationInput) (oauthflow.ClientAuthenticationEvidence, error) {
		return oauthflow.ClientAuthenticationEvidence{ClientID: client.ID, Method: input.Method, VerificationID: "one-time-jti", VerifiedAt: now.Add(time.Second)}, nil
	})
	if _, err := PlanRefreshWithClientVerifier(context.Background(), s, refreshRequest(old.RefreshToken, 2), m, client, input, v, now); err == nil {
		t.Fatal("future client proof accepted")
	}
	v = oauthflow.ClientAuthenticationVerifierFunc(func(context.Context, oauthflow.ClientDefinition, oauthflow.ClientAuthenticationInput) (oauthflow.ClientAuthenticationEvidence, error) {
		return oauthflow.ClientAuthenticationEvidence{ClientID: client.ID, Method: input.Method, VerificationID: "one-time-jti", VerifiedAt: now}, nil
	})
	c, err := PlanRefreshWithClientVerifier(context.Background(), s, refreshRequest(old.RefreshToken, 2), m, client, input, v, now)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := LoginTokenRequest(c.pair)
	signed, err := issuer.IssueToken(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	f, err := FinalizeRefresh(c, signed)
	if err != nil {
		t.Fatal(err)
	}
	h.clientVersions[client.ID]++ // suspend/rotate client registration before commit
	if tokens, err := CommitAndPublishLogin(context.Background(), h, f); err == nil || tokens != (LoginTokens{}) {
		t.Fatal("client registration change bypassed")
	}
	if h.state.Refresh.Families[0].Tokens[0].Status != "current" {
		t.Fatal("failed commit consumed token")
	}
}
