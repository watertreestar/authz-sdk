package refresh

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/authn/lifetime"
	"github.com/watertreestar/authz-sdk/credential"
	"github.com/watertreestar/authz-sdk/credential/apikey"
)

type keys struct{ available bool }

func (k *keys) ActiveDigestKey(context.Context) (apikey.DigestKey, error) {
	return k.DigestKeyByID(context.Background(), "r1")
}

func (k *keys) DigestKeyByID(context.Context, string) (apikey.DigestKey, error) {
	if !k.available {
		return apikey.DigestKey{}, errors.New("unavailable")
	}
	return apikey.DigestKey{ID: "r1", Value: []byte("0123456789abcdef0123456789abcdef")}, nil
}

func newTestMachine(t *testing.T, now *time.Time, keys *keys) *Machine {
	t.Helper()
	machine, err := NewMachine(Config{Keys: keys, MaxFamilyTTL: 24 * time.Hour, Clock: func() time.Time { return *now }})
	if err != nil {
		t.Fatal(err)
	}
	return machine
}

func TestIssueRotateAndReuseRevokesFamily(t *testing.T) {
	now := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	keyProvider := &keys{available: true}
	machine := newTestMachine(t, &now, keyProvider)
	issued, err := machine.Issue(context.Background(), State{}, IssueRequest{Subject: credential.SubjectRef{Type: credential.SubjectUser, ID: "u1", TenantID: "t1"}, Audience: []string{"orders"}, Scopes: []string{"read"}, TTL: time.Hour, Actor: "login"})
	if err != nil || issued.Outcome != OutcomeIssued || !strings.HasPrefix(issued.Plaintext, "rt_") {
		t.Fatalf("issue = %#v, %v", issued, err)
	}
	firstPlaintext := issued.Plaintext
	if strings.Contains(issued.State.Families[0].Tokens[0].Digest, firstPlaintext) {
		t.Fatal("state contains plaintext")
	}

	now = now.Add(time.Minute)
	rotated, err := machine.Rotate(context.Background(), issued.State, firstPlaintext, "client")
	if err != nil || rotated.Outcome != OutcomeRotated || rotated.Plaintext == "" || rotated.State.Version != 2 {
		t.Fatalf("rotate = %#v, %v", rotated, err)
	}
	if rotated.State.Families[0].Tokens[0].Status != TokenConsumed || len(rotated.State.Families[0].Tokens) != 2 {
		t.Fatalf("tokens = %#v", rotated.State.Families[0].Tokens)
	}

	now = now.Add(time.Minute)
	reused, err := machine.Rotate(context.Background(), rotated.State, firstPlaintext, "attacker")
	if err != nil || reused.Outcome != OutcomeReuseDetected || reused.Plaintext != "" || reused.State.Families[0].Status != FamilyRevoked {
		t.Fatalf("reuse = %#v, %v", reused, err)
	}
	if len(reused.Events) != 1 || reused.Events[0].Type != EventReuseDetected {
		t.Fatalf("reuse events = %#v", reused.Events)
	}
}

func TestInvalidTokenAndProviderFailurePreserveState(t *testing.T) {
	now := time.Now().UTC()
	keyProvider := &keys{available: true}
	machine := newTestMachine(t, &now, keyProvider)
	issued, _ := machine.Issue(context.Background(), State{}, IssueRequest{Subject: credential.SubjectRef{Type: credential.SubjectUser, ID: "u1"}, Audience: []string{"orders"}, TTL: time.Hour})
	original := issued.State.Clone()
	replacement := "A"
	if strings.HasSuffix(issued.Plaintext, replacement) {
		replacement = "B"
	}
	tampered := issued.Plaintext[:len(issued.Plaintext)-1] + replacement
	failed, err := machine.Rotate(context.Background(), issued.State, tampered, "")
	if !errors.Is(err, ErrInvalidToken) || failed.State.Version != original.Version || len(failed.Events) != 0 {
		t.Fatalf("tampered = %#v, %v", failed, err)
	}
	keyProvider.available = false
	failed, err = machine.Rotate(context.Background(), issued.State, issued.Plaintext, "")
	if !errors.Is(err, ErrKeyUnavailable) || failed.State.Version != original.Version {
		t.Fatalf("provider = %#v, %v", failed, err)
	}
}

func TestExpiryRevocationAndEventRedaction(t *testing.T) {
	now := time.Now().UTC()
	machine := newTestMachine(t, &now, &keys{available: true})
	issued, _ := machine.Issue(context.Background(), State{}, IssueRequest{Subject: credential.SubjectRef{Type: credential.SubjectUser, ID: "u1"}, Audience: []string{"orders"}, TTL: time.Minute})
	encoded, _ := json.Marshal(issued.Events)
	if strings.Contains(string(encoded), issued.Plaintext) || strings.Contains(string(encoded), "digest") {
		t.Fatalf("event leak = %s", encoded)
	}
	revoked, err := machine.Revoke(issued.State, issued.State.Families[0].ID, "admin")
	if err != nil || revoked.Outcome != OutcomeRevoked || revoked.State.Families[0].Status != FamilyRevoked {
		t.Fatalf("revoke = %#v, %v", revoked, err)
	}
	now = issued.State.Families[0].ExpiresAt
	if _, err := machine.Rotate(context.Background(), issued.State, issued.Plaintext, ""); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expired = %v", err)
	}
}

func TestServiceAndDelegatedRefreshAreDeniedByDefault(t *testing.T) {
	now := time.Now().UTC()
	provider := &keys{available: true}
	machine := newTestMachine(t, &now, provider)
	service := IssueRequest{Subject: credential.SubjectRef{Type: credential.SubjectService, ID: "svc"}, Audience: []string{"orders"}, TTL: time.Minute}
	if transition, err := machine.Issue(context.Background(), State{}, service); !errors.Is(err, ErrRefreshNotAllowed) || transition.State.Version != 0 {
		t.Fatalf("service refresh = %#v, %v", transition, err)
	}
	delegated := IssueRequest{Subject: credential.SubjectRef{Type: credential.SubjectUser, ID: "u1"}, Audience: []string{"orders"}, TTL: time.Minute, DelegationID: "d1"}
	if transition, err := machine.Issue(context.Background(), State{}, delegated); !errors.Is(err, ErrRefreshNotAllowed) || transition.State.Version != 0 {
		t.Fatalf("delegated refresh = %#v, %v", transition, err)
	}
}

func TestIssueWithPolicyAndExplicitServiceOptIn(t *testing.T) {
	now := time.Date(2026, 10, 24, 10, 0, 0, 0, time.UTC)
	provider := &keys{available: true}
	machine, err := NewMachine(Config{
		Keys: provider, MaxFamilyTTL: 24 * time.Hour, Clock: func() time.Time { return now }, AllowServiceSubjects: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := IssueRequest{
		Subject:  credential.SubjectRef{Type: credential.SubjectService, ID: "svc", TenantID: "t1"},
		Audience: []string{"orders"}, TTL: time.Hour,
	}
	if transition, err := machine.IssueWithPolicy(context.Background(), State{}, request, lifetime.ResolvedPolicy{AllowRefresh: false, RefreshTokenTTL: time.Hour}); !errors.Is(err, ErrRefreshNotAllowed) || transition.State.Version != 0 {
		t.Fatalf("disabled policy = %#v, %v", transition, err)
	}
	if transition, err := machine.IssueWithPolicy(context.Background(), State{}, request, lifetime.ResolvedPolicy{AllowRefresh: true, RefreshTokenTTL: 30 * time.Minute}); !errors.Is(err, ErrRefreshNotAllowed) || transition.State.Version != 0 {
		t.Fatalf("ttl exceeds policy = %#v, %v", transition, err)
	}
	transition, err := machine.IssueWithPolicy(context.Background(), State{}, request, lifetime.ResolvedPolicy{AllowRefresh: true, RefreshTokenTTL: time.Hour})
	if err != nil || transition.Outcome != OutcomeIssued || transition.State.Version != 1 {
		t.Fatalf("service opt-in = %#v, %v", transition, err)
	}
}

func FuzzRotate(f *testing.F) {
	now := time.Now().UTC()
	machine, _ := NewMachine(Config{Keys: &keys{available: true}, MaxFamilyTTL: time.Hour, Clock: func() time.Time { return now }})
	f.Add("bad")
	f.Add("rt_AAAAAAAAAAAAAAAA_AAAAAAAAAAAAAAAA_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = machine.Rotate(context.Background(), State{}, raw, "")
	})
}
