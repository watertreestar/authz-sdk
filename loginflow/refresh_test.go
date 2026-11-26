package loginflow

import (
	"context"
	"encoding/json"
	"errors"
	root "github.com/watertreestar/authz-sdk"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/credential/refresh"
	"github.com/watertreestar/authz-sdk/jose"
)

func refreshRequest(token string, n int) RefreshRequest {
	r := request(n)
	return RefreshRequest{OperationID: r.OperationID, RequestFingerprint: r.RequestFingerprint, TokenID: r.TokenID, ActorID: r.ActorID, ClientID: "ios", Token: token}
}
func loggedIn(t *testing.T) (*atomicLoginHost, *refresh.Machine, *jose.Issuer, LoginTokens, time.Time) {
	t.Helper()
	s, m, issuer, _, now := fixture(t)
	h := newHost(s, now)
	tokens, err := Login(context.Background(), s, request(1), LoginDependencies{Issuer: issuer, Refresh: m, Committer: h, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	return h, m, issuer, tokens, now
}
func refreshState(h *atomicLoginHost) RefreshSnapshot {
	return RefreshSnapshot{State: h.load("proof"), ClientType: "public"}
}
func refreshDependencies(h *atomicLoginHost, m *refresh.Machine, issuer *jose.Issuer, now time.Time) LoginDependencies {
	return LoginDependencies{Issuer: issuer, Refresh: m, Committer: h, Clock: func() time.Time { return now }}
}
func preparedRefresh(t *testing.T, s RefreshSnapshot, r RefreshRequest, m *refresh.Machine, issuer *jose.Issuer, now time.Time) *FinalizedLogin {
	t.Helper()
	c, err := PlanRefresh(context.Background(), s, r, m, now)
	if err != nil {
		t.Fatal(err)
	}
	if c.reuse {
		t.Fatal("unexpected reuse")
	}
	req, err := LoginTokenRequest(c.pair)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := issuer.IssueToken(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	f, err := FinalizeRefresh(c, issued)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestRefreshAtomicRotationKeepsBindingEvidenceAndDeadlines(t *testing.T) {
	h, m, issuer, old, now := loggedIn(t)
	before := h.load("proof")
	result, err := Refresh(context.Background(), refreshState(h), refreshRequest(old.RefreshToken, 2), refreshDependencies(h, m, issuer, now))
	if err != nil || result.AccessToken == "" || result.RefreshToken == "" || result.RefreshToken == old.RefreshToken {
		t.Fatal(result, err)
	}
	after := h.load("proof")
	f := after.Refresh.Families[0]
	if f.LoginBinding == nil || f.LoginBinding.Match(before.FamilyRoots[0].Binding) != nil || !f.ExpiresAt.Equal(before.Refresh.Families[0].ExpiresAt) || !f.AuthenticatedAt.Equal(before.Refresh.Families[0].AuthenticatedAt) || !reflect.DeepEqual(f.AuthenticationMethods, before.Refresh.Families[0].AuthenticationMethods) || !after.SessionRoots[0].LastSeenAt.Equal(before.SessionRoots[0].LastSeenAt) {
		t.Fatal("refresh changed immutable facts")
	}
	if len(f.Tokens) != 2 || f.Tokens[0].Status != refresh.TokenConsumed || f.Tokens[1].Status != refresh.TokenCurrent {
		t.Fatal("rotation not persisted")
	}
	consumed := 0
	for _, r := range after.Tokens.Tokens {
		if r.Consumed {
			consumed++
		}
	}
	if consumed != 1 || len(after.Tokens.Tokens) != 4 {
		t.Fatal("tracked refresh not consumed")
	}
	// Ordinary rotation must NOT revoke already-issued access tokens.
	for _, r := range after.Tokens.Tokens {
		if r.Kind == "access_token" && r.Revoked {
			t.Fatal("old access unexpectedly revoked")
		}
	}
	// Binding copy isolation is also required inside refresh state snapshots.
	clone := after.Refresh.Clone()
	clone.Families[0].LoginBinding.SessionID = "other"
	if after.Refresh.Families[0].LoginBinding.SessionID == "other" {
		t.Fatal("shared binding")
	}
}

func TestConcurrentRefreshSingleWinnerThenPersistReuseRevocation(t *testing.T) {
	h, m, issuer, old, now := loggedIn(t)
	snapshot := refreshState(h)
	a := preparedRefresh(t, snapshot, refreshRequest(old.RefreshToken, 2), m, issuer, now)
	b := preparedRefresh(t, snapshot, refreshRequest(old.RefreshToken, 3), m, issuer, now)
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, candidate := range []*FinalizedLogin{a, b} {
		wg.Add(1)
		go func(f *FinalizedLogin) {
			defer wg.Done()
			tokens, err := CommitAndPublishLogin(context.Background(), h, f)
			if err != nil && tokens != (LoginTokens{}) {
				t.Error("losing candidate leaked secrets")
			}
			results <- err
		}(candidate)
	}
	wg.Wait()
	close(results)
	wins := 0
	for err := range results {
		if err == nil {
			wins++
		} else if !errors.Is(err, loginstate.ErrCommitConflict) {
			t.Fatal(err)
		}
	}
	if wins != 1 {
		t.Fatal("multiple refresh commits", wins)
	}
	// Discard the losing candidate. Reloading the consumed token computes a
	// security result which MUST commit before reporting reauthentication.
	tokens, err := Refresh(context.Background(), refreshState(h), refreshRequest(old.RefreshToken, 4), refreshDependencies(h, m, issuer, now))
	if !errors.Is(err, loginstate.ErrReauthenticationRequired) || tokens != (LoginTokens{}) {
		t.Fatal(tokens, err)
	}
	state := h.load("proof")
	if !state.SessionRoots[0].Revoked || !state.FamilyRoots[0].Revoked || state.Refresh.Families[0].Status != refresh.FamilyRevoked {
		t.Fatal("reuse did not revoke roots")
	}
	for _, r := range state.Tokens.Tokens {
		if !r.Revoked {
			t.Fatal("reuse left access active")
		}
	}
	if _, err := PlanRefresh(context.Background(), refreshState(h), refreshRequest(old.RefreshToken, 5), m, now); err == nil {
		t.Fatal("revoked chain refresh accepted")
	}
}

func TestRefreshForgedSecretAndOwnershipCannotRevoke(t *testing.T) {
	h, m, _, old, now := loggedIn(t)
	before := h.load("proof")
	fake := old.RefreshToken[:len(old.RefreshToken)-4] + "AAAA"
	for _, token := range []string{fake, "rt_bad", old.RefreshToken + " "} {
		if _, err := PlanRefresh(context.Background(), refreshState(h), refreshRequest(token, 2), m, now); err == nil {
			t.Fatal("forged token accepted")
		}
	}
	req := refreshRequest(old.RefreshToken, 2)
	req.ClientID = "other"
	if _, err := PlanRefresh(context.Background(), refreshState(h), req, m, now); err == nil {
		t.Fatal("cross client accepted")
	}
	foreign := refreshState(h)
	foreign.State.Scope.TenantID = "other"
	if _, err := PlanRefresh(context.Background(), foreign, refreshRequest(old.RefreshToken, 2), m, now); err == nil {
		t.Fatal("cross tenant accepted")
	}
	confidential := refreshState(h)
	confidential.ClientType = "confidential"
	if _, err := PlanRefresh(context.Background(), confidential, refreshRequest(old.RefreshToken, 2), m, now); err == nil {
		t.Fatal("unverified confidential client")
	}
	if !reflect.DeepEqual(before, h.load("proof")) {
		t.Fatal("forgery mutated state")
	}
}

func TestRefreshFailuresRollbackAndReuseFailureIsUnavailable(t *testing.T) {
	for _, name := range []string{"audit", "sign", "deadline", "unknown"} {
		t.Run(name, func(t *testing.T) {
			h, m, issuer, old, now := loggedIn(t)
			before := h.load("proof")
			dep := refreshDependencies(h, m, issuer, now)
			switch name {
			case "audit":
				h.failEvents = true
			case "sign":
				dep.Issuer = issuerFunc(func(context.Context, root.TokenIssueRequest) (root.IssuedToken, error) {
					return root.IssuedToken{}, errors.New("sign failed")
				})
			case "deadline":
				h.now = now.Add(15 * time.Minute)
			case "unknown":
				h.unknownAfterCommit = true
			}
			result, err := Refresh(context.Background(), refreshState(h), refreshRequest(old.RefreshToken, 2), dep)
			if err == nil || result != (LoginTokens{}) {
				t.Fatal("failure published tokens", err)
			}
			if name != "unknown" && !reflect.DeepEqual(before, h.load("proof")) {
				t.Fatal("partial rotation")
			}
		})
	}
	h, m, issuer, old, now := loggedIn(t)
	dep := refreshDependencies(h, m, issuer, now)
	if _, err := Refresh(context.Background(), refreshState(h), refreshRequest(old.RefreshToken, 2), dep); err != nil {
		t.Fatal(err)
	}
	h.failEvents = true
	result, err := Refresh(context.Background(), refreshState(h), refreshRequest(old.RefreshToken, 3), dep)
	if !errors.Is(err, loginstate.ErrUnavailable) || result != (LoginTokens{}) || h.state.SessionRoots[0].Revoked {
		t.Fatal("failed reuse claimed persisted revocation", err)
	}
}

func TestRefreshScopeNarrowingAndIdleBoundary(t *testing.T) {
	h, m, issuer, old, now := loggedIn(t)
	s := refreshState(h)
	req := refreshRequest(old.RefreshToken, 2)
	req.Scopes = []string{"write"}
	if _, err := PlanRefresh(context.Background(), s, req, m, now); err == nil {
		t.Fatal("scope expansion")
	}
	req = refreshRequest(old.RefreshToken, 2)
	req.Audience = []string{"admin"}
	if _, err := PlanRefresh(context.Background(), s, req, m, now); err == nil {
		t.Fatal("audience expansion")
	}
	if _, err := PlanRefresh(context.Background(), s, refreshRequest(old.RefreshToken, 2), m, now.Add(15*time.Minute)); err == nil {
		t.Fatal("idle deadline accepted")
	}
	candidate := preparedRefresh(t, s, refreshRequest(old.RefreshToken, 2), m, issuer, now)
	data, _ := json.Marshal(candidate.Plan())
	if strings.Contains(string(data), old.RefreshToken) {
		t.Fatal("old secret in plan")
	}
}
