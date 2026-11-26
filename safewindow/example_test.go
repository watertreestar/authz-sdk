package safewindow_test

import (
	"fmt"
	"time"

	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/safewindow"
)

func ExampleOpenSafe() {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	start := now.Add(-time.Hour)
	b := loginstate.Binding{SchemaVersion: 1, Issuer: "https://issuer.example", TenantID: "tenant", SubjectType: "user", SubjectID: "internal-user-id", AppID: "bank", ClientID: "web", SessionID: "session", FamilyID: "family", AuthVersion: 1}
	a := loginstate.Access{Profile: loginstate.UserSessionProfile, Binding: b, TokenID: "access", IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Minute), AuthenticatedAt: start, Methods: []string{"password"}, Assurance: 1, Scopes: []string{"withdraw"}, Audience: []string{"api"}}
	// These are committed host records and verified access claims, not request JSON.
	s := safewindow.Snapshot{State: safewindow.State{Binding: b}, Policy: safewindow.Policy{Issuer: b.Issuer, TenantID: b.TenantID, AppID: b.AppID, ClientID: b.ClientID, Scene: "withdraw", Version: 1, Enabled: true, WindowTTL: 10 * time.Minute, ProofMaxAge: time.Minute, MinimumAssurance: 2, RequiredMethods: []authn.AuthMethod{authn.MethodTOTP}}, Login: loginstate.Snapshot{
		Token:    loginstate.TokenRecord{Access: a, Kind: "access_token", Version: 1},
		Session:  loginstate.SessionRoot{Binding: b, Version: 1, PlatformClass: "web", CreatedAt: start, AuthenticatedAt: start, LastSeenAt: now, ExpiresAt: now.Add(time.Hour), AbsoluteExpiresAt: now.Add(time.Hour)},
		Family:   loginstate.FamilyRoot{Binding: b, Version: 1, CreatedAt: start, ExpiresAt: now.Add(time.Hour)},
		Security: loginstate.SecurityState{Scope: b.Scope(), AppID: b.AppID, ClientID: b.ClientID, AccountEnabled: true, ClientEnabled: true, AppEnabled: true, UserSessionAllowed: true, AuthVersion: 1, AccountVersion: 1, ClientPolicyVersion: 1},
	}}
	// The host has actually verified TOTP and persisted a single-use local proof.
	proof := safewindow.VerificationProof{ID: "local-proof", Version: 1, Binding: b, Scene: "withdraw", PolicyVersion: 1, VerifiedAt: now, ExpiresAt: now.Add(time.Minute), Evidence: []authn.AuthenticationEvidence{{Method: authn.MethodTOTP, VerificationID: "verified-ceremony", Assurance: 2, AuthenticatedAt: now}}}
	transition, err := safewindow.OpenSafe(s, a, proof, now)
	if err != nil {
		panic(err)
	}
	fmt.Println(transition.Proof.Consumed, transition.State.Windows[0].ExpiresAt.Sub(now))
	// Only after host commits State + Proof + Audit with the version/time fences:
	s.State = transition.State
	_, err = safewindow.CheckSafe(s, a, now)
	fmt.Println(err == nil)
	s.Policy.Scene = "password-change"
	_, err = safewindow.CheckSafe(s, a, now)
	fmt.Println(err != nil)
	// Output:
	// true 10m0s
	// true
	// true
}
