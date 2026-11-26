package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/credential"
)

func TestAccountAndBindingLifecycle(t *testing.T) {
	now := time.Date(2026, 10, 25, 1, 0, 0, 0, time.UTC)
	machine := NewMachine(WithClock(func() time.Time { return now }))
	state, events, err := machine.CreateAccount(State{}, Account{ID: "u1", TenantID: "t1", Attributes: map[string]string{"name": "Alice"}}, "admin")
	if err != nil || state.Version != 1 || len(events) != 1 || !events[0].Valid() {
		t.Fatalf("create=%#v events=%#v err=%v", state, events, err)
	}
	state, events, err = machine.Bind(state, IdentityBinding{ID: "b1", TenantID: "t1", AppID: "pc", AccountID: "u1", Provider: "LOCAL", Identifier: " Alice ", CredentialID: "c1"}, "admin")
	if err != nil || state.Version != 2 || state.Bindings[0].Identifier != "alice" || events[0].Resource.ID != "b1" {
		t.Fatalf("bind=%#v events=%#v err=%v", state, events, err)
	}
	if _, _, err := machine.Bind(state, IdentityBinding{ID: "b2", TenantID: "t1", AppID: "pc", AccountID: "u1", Provider: "local", Identifier: "ALICE"}, "admin"); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate error=%v", err)
	}
	state, _, err = machine.SetAccountStatus(state, "t1", "u1", AccountSuspended, "admin")
	if err != nil || state.Accounts[0].AuthVersion != 1 {
		t.Fatalf("suspend=%#v err=%v", state, err)
	}
	state, _, err = machine.Unbind(state, "b1", "admin")
	if err != nil || len(state.Bindings) != 0 {
		t.Fatalf("unbind=%#v err=%v", state, err)
	}
}

func TestIdentityStatusVersionAndPasswordProjection(t *testing.T) {
	now := time.Now()
	machine := NewMachine(WithClock(func() time.Time { return now }))
	state, _, _ := machine.CreateAccount(State{}, Account{ID: "u", TenantID: "t"}, "admin")
	state, _, err := machine.BumpAuthVersion(state, "t", "u", "admin")
	if err != nil || state.Accounts[0].AuthVersion != 1 {
		t.Fatal(err)
	}
	state, _, _ = machine.Bind(state, IdentityBinding{ID: "b", TenantID: "t", AppID: "pc", AccountID: "u", Provider: "local", Identifier: "User", CredentialID: "c"}, "admin")
	state, _, effects, err := machine.SetBindingStatusWithEffects(state, "b", BindingSuspended, "admin")
	if err != nil || len(effects) != 2 || state.Accounts[0].AuthVersion != 2 {
		t.Fatal(err)
	}
	if _, _, err = machine.SetBindingStatus(state, "b", BindingSuspended, "admin"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err=%v", err)
	}
	state, _, _ = machine.SetBindingStatus(state, "b", BindingActive, "admin")
	resolver := SnapshotPasswordResolver{Identities: state, Credentials: credential.State{Records: []credential.Record{{ID: "c", Kind: credential.KindPassword, Status: credential.StatusActive, Subject: credential.SubjectRef{Type: credential.SubjectUser, ID: "u", TenantID: "t"}}}}}
	resolved, err := resolver.ResolvePasswordIdentity(context.Background(), "t", "pc", "local", " user ")
	if err != nil || resolved.Principal.ID != "u" || resolved.AuthVersion != 3 {
		t.Fatalf("resolved=%#v err=%v", resolved, err)
	}
	if _, err = resolver.ResolvePasswordIdentity(context.Background(), "t", "pc", "local", "missing"); !errors.Is(err, ErrBindingNotFound) {
		t.Fatalf("err=%v", err)
	}
}

func TestProviderSpecificIdentifierNormalizationAndUnbindEffects(t *testing.T) {
	now := time.Now()
	machine := NewMachine(WithClock(func() time.Time { return now }))
	state, _, _ := machine.CreateAccount(State{}, Account{ID: "u", TenantID: "t"}, "admin")
	state, _, err := machine.Bind(state, IdentityBinding{ID: "oidc-1", TenantID: "t", AppID: "pc", AccountID: "u", Provider: "OIDC", Identifier: "Subject-A"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, found := state.Binding("t", "pc", "oidc", "subject-a"); found {
		t.Fatal("OIDC subject must remain case-sensitive")
	}
	if binding, found := state.Binding("t", "pc", "OIDC", "Subject-A"); !found || binding.Provider != "oidc" {
		t.Fatalf("binding=%#v found=%v", binding, found)
	}
	next, _, effects, err := machine.UnbindWithEffects(state, "oidc-1", "admin")
	if err != nil || len(effects) != 2 || next.Accounts[0].AuthVersion != 1 {
		t.Fatalf("next=%#v effects=%#v err=%v", next, effects, err)
	}
}

func TestIdentityInvalidTransitions(t *testing.T) {
	machine := NewMachine()
	state := State{}
	if _, _, err := machine.CreateAccount(state, Account{}, ""); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	state, _, _ = machine.CreateAccount(state, Account{ID: "u", TenantID: "t"}, "x")
	if _, _, err := machine.CreateAccount(state, Account{ID: "u", TenantID: "t"}, "x"); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if _, _, err := machine.Bind(state, IdentityBinding{ID: "b", TenantID: "t", AccountID: "missing", Provider: "p", Identifier: "i"}, "x"); !errors.Is(err, ErrAccountNotFound) {
		t.Fatal(err)
	}
	if _, _, err := machine.BumpAuthVersion(state, "t", "missing", "x"); !errors.Is(err, ErrAccountNotFound) {
		t.Fatal(err)
	}
	if _, _, err := machine.Unbind(state, "missing", "x"); !errors.Is(err, ErrBindingNotFound) {
		t.Fatal(err)
	}
}

func TestStateCloneIsolation(t *testing.T) {
	state := State{Accounts: []Account{{Attributes: map[string]string{"x": "1"}}}, Bindings: []IdentityBinding{{Attributes: map[string]string{"y": "2"}}}}
	clone := state.Clone()
	clone.Accounts[0].Attributes["x"] = "changed"
	clone.Bindings[0].Attributes["y"] = "changed"
	if state.Accounts[0].Attributes["x"] != "1" || state.Bindings[0].Attributes["y"] != "2" {
		t.Fatal("clone mutated source")
	}
}
