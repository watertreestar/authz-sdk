package loginflow

import (
	"context"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/credential/refresh"
	"github.com/watertreestar/authz-sdk/jose"
	"github.com/watertreestar/authz-sdk/keyring"
)

func TestBoundFamilyCannotUseLegacyRefreshEntry(t *testing.T) {
	h, m, _, old, now := loggedIn(t)
	s := h.load("proof")
	if _, err := m.Rotate(context.Background(), s.Refresh, old.RefreshToken, "alice"); err == nil {
		t.Fatal("unbound rotation bypassed online checks")
	}
	if _, err := m.RotateForClient(context.Background(), s.Refresh, old.RefreshToken, "ios", "alice"); err == nil {
		t.Fatal("legacy OAuth rotation bypassed lifecycle")
	}
	f, token, err := m.InspectForClient(context.Background(), s.Refresh, old.RefreshToken, "ios")
	if err != nil || token.Status != refresh.TokenCurrent || f.LoginBinding == nil {
		t.Fatal(err)
	}
	f.LoginBinding.SessionID = "other"
	if _, err := m.RotateForLogin(context.Background(), s.Refresh, old.RefreshToken, *f.LoginBinding, "alice"); err == nil {
		t.Fatal("binding substitution accepted")
	}
	if _, err := PlanRefresh(context.Background(), refreshState(h), refreshRequest(old.RefreshToken, 2), m, now); err != nil {
		t.Fatal("inspect mutated binding", err)
	}
}

func TestRefreshAfterAccessExpiryAndNearIdleLimitDoesNotRenewEvidence(t *testing.T) {
	s, m, issuer, keys, start := fixture(t)
	h := newHost(s, start)
	old, err := Login(context.Background(), s, request(1), LoginDependencies{Issuer: issuer, Refresh: m, Committer: h, Clock: func() time.Time { return start }})
	if err != nil {
		t.Fatal(err)
	}
	now := start.Add(6 * time.Minute) // Access expired; session idle window still valid.
	m, err = refresh.NewMachine(refresh.Config{Keys: loginDigestKeys{}, MaxFamilyTTL: 24 * time.Hour, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	issuer, err = jose.NewIssuer(jose.IssuerConfig{Issuer: keys.metadata().Issuer, Algorithm: keyring.AlgorithmEdDSA, Keys: keys, MaxTokenTTL: time.Hour, RequireUserSession: true, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	h.now = now
	c, err := PlanRefresh(context.Background(), refreshState(h), refreshRequest(old.RefreshToken, 2), m, now)
	if err != nil {
		t.Fatal("required unexpired access", err)
	}
	if !c.Access().AuthenticatedAt.Equal(start) {
		t.Fatal("refresh made authentication fresh")
	}
	req, _ := LoginTokenRequest(c.pair)
	signed, err := issuer.IssueToken(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	final, err := FinalizeRefresh(c, signed)
	if err != nil {
		t.Fatal(err)
	}
	result, err := CommitAndPublishLogin(context.Background(), h, final)
	if err != nil {
		t.Fatal(err)
	}
	if !h.state.SessionRoots[0].LastSeenAt.Equal(start) {
		t.Fatal("background refresh touched activity")
	}
	// Another refresh near the idle boundary is clipped to that boundary, not
	// a new idle lifetime. At the boundary, refresh cannot resurrect the session.
	now = start.Add(14 * time.Minute)
	c, err = PlanRefresh(context.Background(), refreshState(h), refreshRequest(result.RefreshToken, 3), m, now)
	if err != nil || !c.Access().ExpiresAt.Equal(start.Add(15*time.Minute)) {
		t.Fatal("refresh extended idle deadline", err)
	}
	now = start.Add(15 * time.Minute)
	if _, err := PlanRefresh(context.Background(), refreshState(h), refreshRequest(result.RefreshToken, 4), m, now); err == nil {
		t.Fatal("idle session resurrected")
	}
}
