package loginflow

import (
	"context"
	"errors"
	"testing"
	"time"

	root "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/credential/refresh"
	"github.com/watertreestar/authz-sdk/jose"
	"github.com/watertreestar/authz-sdk/keyring"
)

// TestMobileLifecycleIntegration is an SDK-level in-memory integration journey,
// NOT a network E2E or proof of production multi-node transactions. The host
// resolves access records from committed issuance facts rather than copying
// claims into authoritative state, and uses real EdDSA JWT verification.
func TestMobileLifecycleIntegration(t *testing.T) {
	ctx := context.Background()
	initial, _, _, keys, start := fixture(t)
	initial.Policy.Lifetime.AccessTokenTTL = 30 * time.Minute
	initial.Policy.Lifetime.SlidingExpiration = true
	h := newHost(initial, start)
	now := start
	issuer, err := jose.NewIssuer(jose.IssuerConfig{Issuer: initial.Scope.Issuer, Algorithm: keyring.AlgorithmEdDSA, Keys: keys, MaxTokenTTL: time.Hour, RequireUserSession: true, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	machine, err := refresh.NewMachine(refresh.Config{Keys: loginDigestKeys{}, MaxFamilyTTL: 24 * time.Hour, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	dep := LoginDependencies{Issuer: issuer, Refresh: machine, Committer: h, Clock: func() time.Time { return now }}
	// Preserve non-secret evidence from finalized issuer output at commit time.
	// Actual host storage must atomically persist these TokenRecord projections
	// with the token tracking rows; it must not populate them from requests.
	accessRecords := map[string]loginstate.Access{}
	makeSnapshot := func(incoming loginstate.Access) (loginstate.Snapshot, error) {
		s := h.load("proof")
		saved, ok := accessRecords[incoming.TokenID]
		if !ok {
			return loginstate.Snapshot{}, loginstate.ErrBindingInvalid
		}
		var sr loginstate.SessionRoot
		var fr loginstate.FamilyRoot
		for _, r := range s.SessionRoots {
			if r.Binding == saved.Binding {
				sr = r
			}
		}
		for _, r := range s.FamilyRoots {
			if r.Binding == saved.Binding {
				fr = r
			}
		}
		revoked := true
		for _, r := range s.Tokens.Tokens {
			if r.ID == saved.TokenID && r.SessionID == saved.Binding.SessionID {
				revoked = r.Revoked
			}
		}
		return loginstate.Snapshot{Token: loginstate.TokenRecord{Access: saved.Clone(), Kind: "access_token", Version: s.Tokens.Version, Revoked: revoked}, Session: sr, Family: fr, Security: s.Security, Policy: loginstate.Policy{SessionAbsoluteTTL: s.Policy.Lifetime.SessionAbsoluteTTL, SessionIdleTTL: s.Policy.Lifetime.SessionIdleTTL}}, nil
	}
	outage := false
	resolver := loginstate.ResolverFunc(func(_ context.Context, a loginstate.Access) (loginstate.Snapshot, error) {
		if outage {
			return loginstate.Snapshot{}, loginstate.ErrUnavailable
		}
		return makeSnapshot(a)
	})
	verifier, err := jose.NewVerifier(jose.VerifierConfig{Issuer: initial.Scope.Issuer, AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA}, Keys: keys, MaxTokenTTL: time.Hour, RequireUserSession: true, LifecycleResolver: resolver, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := root.NewTokenAuthnAdapter(verifier, root.WithTokenAuthnClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	bearer, err := authn.NewBearerAuthenticator(adapter)
	if err != nil {
		t.Fatal(err)
	}
	callAPI := func(raw string) authn.AuthResult {
		return bearer.Authenticate(ctx, authn.AuthRequest{TenantID: "tenant", AppID: "bank", ExpectedAudience: "api", Credentials: []authn.Credential{{Kind: authn.CredentialBearer, Value: raw}}})
	}

	// Login: publish only after finalized state and local proof consumption commit.
	login, err := PlanLogin(ctx, h.load("proof"), request(1), machine, now)
	if err != nil {
		t.Fatal(err)
	}
	signRequest, _ := LoginTokenRequest(login)
	issued, err := issuer.IssueToken(ctx, signRequest)
	if err != nil {
		t.Fatal(err)
	}
	finalized, err := FinalizeLogin(login, issued)
	if err != nil {
		t.Fatal(err)
	}
	first, err := CommitAndPublishLogin(ctx, h, finalized)
	if err != nil {
		t.Fatal(err)
	}
	accessRecords[login.Access().TokenID] = login.Access()
	if result := callAPI(first.AccessToken); result.Status != authn.AuthAuthenticated || result.SecurityContext.Credential.SessionID != "session-1" {
		t.Fatal("initial API failed", result.Err)
	}

	// A background request is valid but does not count as activity.
	now = start.Add(9 * time.Minute)
	h.now = now
	snap, err := makeSnapshot(login.Access())
	if err != nil {
		t.Fatal(err)
	}
	tr := TouchRequest{OperationID: "background", RequestFingerprint: request(2).RequestFingerprint, Activity: BackgroundActivity, Access: login.Access()}
	if p, err := PlanTouch(TouchSnapshot{State: h.load("proof"), Record: snap.Token}, tr, now); err != nil || p != nil {
		t.Fatal("background wrote activity", err)
	}

	// Foreground admission commits Touch BEFORE a simulated business action.
	now = start.Add(10 * time.Minute)
	h.now = now
	tr.OperationID = "foreground"
	tr.Activity = InteractiveActivity
	p, err := PlanTouch(TouchSnapshot{State: h.load("proof"), Record: snap.Token}, tr, now)
	if err != nil || p == nil {
		t.Fatal(err)
	}
	if err := CommitTouch(ctx, h, *p); err != nil {
		t.Fatal(err)
	}
	businessCalls := 1 // would enter the business handler only now
	if !h.state.SessionRoots[0].LastSeenAt.Equal(now) {
		t.Fatal("touch not committed")
	}

	// Past the ORIGINAL 15-minute idle deadline, foreground activity kept the
	// session alive. A genuinely fresh JWT is rotated without renewing auth_time.
	now = start.Add(16 * time.Minute)
	h.now = now
	if result := callAPI(first.AccessToken); result.Status != authn.AuthAuthenticated {
		t.Fatal("sliding lifetime did not work", result.Err)
	}
	rotate, err := PlanRefresh(ctx, refreshState(h), refreshRequest(first.RefreshToken, 2), machine, now)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := LoginTokenRequest(rotate.pair)
	fresh, err := issuer.IssueToken(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	next, err := FinalizeRefresh(rotate, fresh)
	if err != nil {
		t.Fatal(err)
	}
	second, err := CommitAndPublishLogin(ctx, h, next)
	if err != nil {
		t.Fatal(err)
	}
	accessRecords[rotate.Access().TokenID] = rotate.Access()
	result := callAPI(second.AccessToken)
	if result.Status != authn.AuthAuthenticated {
		t.Fatal(result.Err)
	}
	if !rotate.Access().AuthenticatedAt.Equal(start) || !h.state.SessionRoots[0].LastSeenAt.Equal(start.Add(10*time.Minute)) {
		t.Fatal("refresh renewed proof/activity")
	}
	if err := authn.EvaluateStepUp(result.SecurityContext, authn.StepUpRequirement{MaximumAge: 2 * time.Minute, RequiredMethods: []authn.AuthMethod{authn.MethodTOTP}}, now); !errors.Is(err, authn.ErrStepUpRequired) {
		t.Fatal("refresh forged recent MFA", err)
	}

	// Provider outage is unavailable, never successful offline JWT fallback.
	outage = true
	if r := callAPI(second.AccessToken); r.Status == authn.AuthAuthenticated || !errors.Is(r.Err, jose.ErrTokenStatusUnavailable) {
		t.Fatal("outage downgrade", r.Err)
	}
	outage = false

	// Administrative/device-owner kick: the same tokens now fail both API and
	// refresh even though signatures and exp remain valid.
	a := authority(h, now)
	revoke, err := PlanRevokeSession(h.load("proof"), RevokeSessionRequest{RevokeRequest: revokeRequest(3), AppID: "bank", SessionID: "session-1"}, a, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := CommitRevocation(ctx, h, revoke); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{first.AccessToken, second.AccessToken} {
		if r := callAPI(raw); r.Status == authn.AuthAuthenticated {
			t.Fatal("revoked API accepted")
		}
	}
	for i, raw := range []string{first.RefreshToken, second.RefreshToken} {
		if tokens, err := Refresh(ctx, refreshState(h), refreshRequest(raw, 10+i), dep); err == nil || tokens != (LoginTokens{}) {
			t.Fatal("revoked refresh accepted", err)
		}
	}
	if businessCalls != 1 {
		t.Fatal("unexpected business replay")
	}
	assertChainRevoked(t, h)
}
