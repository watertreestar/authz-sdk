package loginflow

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	root "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/accountsystem"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/jose"
	"github.com/watertreestar/authz-sdk/keyring"
	"github.com/watertreestar/authz-sdk/middleware/httpauth"
)

// This journey shares issuer, signing keys, tenant, application, client and
// local account ID. Even jti/session/operation fixture IDs deliberately overlap.
// Only the canonical subject namespace separates the two account systems.
// atomicLoginHost is an in-memory host contract fixture, not production storage.
func TestAccountSystemLifecycleIsolation(t *testing.T) {
	ctx := context.Background()
	initial, machine, issuer, keys, now := fixture(t)
	hosts := map[loginstate.Scope]*atomicLoginHost{}
	accessRecords := map[loginstate.Scope]map[string]loginstate.Access{}
	resolver := loginstate.ResolverFunc(func(_ context.Context, incoming loginstate.Access) (loginstate.Snapshot, error) {
		scope := incoming.Binding.Scope()
		h := hosts[scope]
		if h == nil {
			return loginstate.Snapshot{}, loginstate.ErrBindingInvalid
		}
		saved, exists := accessRecords[scope][incoming.TokenID]
		if !exists {
			return loginstate.Snapshot{}, loginstate.ErrBindingInvalid
		}
		s := h.load("proof")
		result := loginstate.Snapshot{
			Token:    loginstate.TokenRecord{Access: saved.Clone(), Kind: "access_token", Version: s.Tokens.Version, Revoked: true},
			Security: s.Security,
			Policy:   loginstate.Policy{SessionAbsoluteTTL: s.Policy.Lifetime.SessionAbsoluteTTL, SessionIdleTTL: s.Policy.Lifetime.SessionIdleTTL},
		}
		for _, sr := range s.SessionRoots {
			if sr.Binding == saved.Binding {
				result.Session = sr
			}
		}
		for _, fr := range s.FamilyRoots {
			if fr.Binding == saved.Binding {
				result.Family = fr
			}
		}
		for _, record := range s.Tokens.Tokens {
			if record.ID == saved.TokenID && record.SessionID == saved.Binding.SessionID {
				result.Token.Revoked = record.Revoked
			}
		}
		return result, nil
	})
	verifier, err := jose.NewVerifier(jose.VerifierConfig{
		Issuer: initial.Scope.Issuer, AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA},
		Keys: keys, MaxTokenTTL: time.Hour, RequireUserSession: true, LifecycleResolver: resolver,
		Clock: func() time.Time { return now },
	})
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
	systems := map[string]*accountsystem.System{}
	byName := map[string]*atomicLoginHost{}
	tokens := map[string]LoginTokens{}
	router := http.NewServeMux()
	for _, name := range []string{"user", "admin"} {
		system, err := accountsystem.New(accountsystem.Config{Name: name, Authenticators: []authn.Authenticator{bearer}, Clock: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		scope, err := system.Scope(initial.Scope.Issuer, initial.Scope.TenantID, "1001")
		if err != nil {
			t.Fatal(err)
		}
		s := initial
		s.Scope, s.Security.Scope, s.Proof.Scope = scope, scope, scope
		h := newHost(s, now)
		hosts[scope], byName[name], systems[name] = h, h, system
		accessRecords[scope] = map[string]loginstate.Access{}
		r := request(1)
		r.ActorID = scope.SubjectID
		candidate, err := PlanLogin(ctx, h.load("proof"), r, machine, now)
		if err != nil {
			t.Fatal(err)
		}
		signRequest, err := LoginTokenRequest(candidate)
		if err != nil {
			t.Fatal(err)
		}
		issued, err := issuer.IssueToken(ctx, signRequest)
		if err != nil {
			t.Fatal(err)
		}
		finalized, err := FinalizeLogin(candidate, issued)
		if err != nil {
			t.Fatal(err)
		}
		tokens[name], err = CommitAndPublishLogin(ctx, h, finalized)
		if err != nil {
			t.Fatal(err)
		}
		accessRecords[scope][candidate.Access().TokenID] = candidate.Access()
		router.Handle("/"+name, httpauth.Authentication(system, httpauth.RequestConfig{TenantID: scope.TenantID, ExpectedAudience: "api"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			security, ok := httpauth.SecurityContextFromContext(r.Context())
			if !ok || security.Principal.ID != scope.SubjectID {
				t.Error("middleware discarded account identity")
			}
			w.WriteHeader(http.StatusNoContent)
		})))
	}
	call := func(name, token string, expected int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/"+name, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, r)
		if response.Code != expected {
			t.Fatalf("%s endpoint: status %d, want %d", name, response.Code, expected)
		}
	}
	call("user", tokens["user"].AccessToken, http.StatusNoContent)
	call("admin", tokens["admin"].AccessToken, http.StatusNoContent)
	call("admin", tokens["user"].AccessToken, http.StatusUnauthorized)
	call("user", tokens["admin"].AccessToken, http.StatusUnauthorized)
	if systems["user"].Name() == systems["admin"].Name() || byName["user"].state.Scope == byName["admin"].state.Scope {
		t.Fatal("account namespaces collapsed")
	}

	users, admins := byName["user"], byName["admin"]
	adminBefore := admins.load("proof")
	badRefresh := refreshRequest(tokens["user"].RefreshToken, 2)
	badRefresh.ActorID = admins.state.Scope.SubjectID
	if _, err := PlanRefresh(ctx, refreshState(admins), badRefresh, machine, now); err == nil {
		t.Fatal("another system's refresh token was accepted")
	}
	rotate := func(name string, n int) LoginTokens {
		t.Helper()
		h := byName[name]
		r := refreshRequest(tokens[name].RefreshToken, n)
		r.ActorID = h.state.Scope.SubjectID
		candidate, err := PlanRefresh(ctx, refreshState(h), r, machine, now)
		if err != nil {
			t.Fatal(err)
		}
		req, err := LoginTokenRequest(candidate.pair)
		if err != nil {
			t.Fatal(err)
		}
		issued, err := issuer.IssueToken(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		finalized, err := FinalizeRefresh(candidate, issued)
		if err != nil {
			t.Fatal(err)
		}
		pair, err := CommitAndPublishLogin(ctx, h, finalized)
		if err != nil {
			t.Fatal(err)
		}
		accessRecords[h.state.Scope][candidate.Access().TokenID] = candidate.Access()
		return pair
	}
	fresh := rotate("user", 2)
	call("user", fresh.AccessToken, http.StatusNoContent)
	call("admin", fresh.AccessToken, http.StatusUnauthorized)
	if !reflect.DeepEqual(adminBefore, admins.load("proof")) {
		t.Fatal("user refresh modified admin state")
	}
	a := authority(users, now)
	if _, err := PlanRevokeSubject(admins.load("proof"), RevokeSubjectRequest{RevokeRequest: revokeRequest(3)}, a, now); err == nil {
		t.Fatal("self-logout authority crossed account systems")
	}
	plan, err := PlanRevokeSubject(users.load("proof"), RevokeSubjectRequest{RevokeRequest: revokeRequest(3)}, a, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := CommitRevocation(ctx, users, plan); err != nil {
		t.Fatal(err)
	}
	call("user", tokens["user"].AccessToken, http.StatusUnauthorized)
	call("user", fresh.AccessToken, http.StatusUnauthorized)
	if _, err := PlanRefresh(ctx, refreshState(users), refreshRequest(fresh.RefreshToken, 4), machine, now); err == nil {
		t.Fatal("logged-out user's refresh token still works")
	}
	call("admin", tokens["admin"].AccessToken, http.StatusNoContent)
	if !reflect.DeepEqual(adminBefore, admins.load("proof")) {
		t.Fatal("user logout changed admin state")
	}
	adminFresh := rotate("admin", 2)
	call("admin", adminFresh.AccessToken, http.StatusNoContent)
}
