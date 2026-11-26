package loginflow

import (
	"context"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/jose"
	"github.com/watertreestar/authz-sdk/keyring"
)

func TestRevocationImmediatelyRejectsNewOnlineChecksButNotCompletedWork(t *testing.T) {
	s, m, issuer, keys, now := fixture(t)
	h := newHost(s, now)
	final := prepared(t, s, request(1), m, issuer, now)
	tokens, err := CommitAndPublishLogin(context.Background(), h, final)
	if err != nil {
		t.Fatal(err)
	}
	savedAccess := final.planAccessForTest(loginstate.Access{})
	resolver := loginstate.ResolverFunc(func(_ context.Context, _ loginstate.Access) (loginstate.Snapshot, error) {
		snapshot := h.load("proof")
		revoked := false
		for _, record := range snapshot.Tokens.Tokens {
			if record.ID == savedAccess.TokenID {
				revoked = record.Revoked
			}
		}
		return loginstate.Snapshot{Token: loginstate.TokenRecord{Access: savedAccess.Clone(), Kind: "access_token", Version: snapshot.Tokens.Version, Revoked: revoked}, Session: snapshot.SessionRoots[0], Family: snapshot.FamilyRoots[0], Security: snapshot.Security, Policy: loginstate.Policy{SessionIdleTTL: 15 * time.Minute}}, nil
	})
	verifier, err := jose.NewVerifier(jose.VerifierConfig{Issuer: s.Scope.Issuer, AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA}, Keys: keys, MaxTokenTTL: time.Hour, RequireUserSession: true, LifecycleResolver: resolver, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	inFlight, err := verifier.VerifyToken(context.Background(), tokens.AccessToken, "api")
	if err != nil {
		t.Fatal(err)
	}
	a := authority(h, now)
	if err := CommitRevocation(context.Background(), h, localPlan(t, h, a, now, 2)); err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.VerifyToken(context.Background(), tokens.AccessToken, "api"); err == nil {
		t.Fatal("new online check accepted revoked login")
	}
	// Previously returned evidence is an immutable snapshot, not a callback that
	// can cancel already admitted business work. Strong business commits must
	// compare its fence against authoritative current state atomically.
	if inFlight.Lifecycle == nil || inFlight.Lifecycle.SessionVersion == h.state.SessionRoots[0].Version {
		t.Fatal("missing/unchanged business fence")
	}
}
