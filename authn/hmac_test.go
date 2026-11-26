package authn

import (
	"context"
	"errors"
	"github.com/watertreestar/authz-sdk/replay"
	"testing"
	"time"
)

type hmacVerifierStub struct {
	identity HMACIdentity
	err      error
	input    HMACRequest
	canon    []byte
}

func (v *hmacVerifierStub) VerifyHMAC(_ context.Context, input HMACRequest, canonical []byte, signature string) (HMACIdentity, error) {
	v.input = input
	v.canon = append([]byte(nil), canonical...)
	if signature != "signature" {
		return HMACIdentity{}, ErrInvalidCredentials
	}
	return v.identity, v.err
}

type hmacReplayStub struct {
	used  bool
	err   error
	key   string
	nonce string
}

func (r *hmacReplayStub) UseHMACNonce(_ context.Context, keyID, nonce string, _ time.Time) (bool, error) {
	r.key, r.nonce = keyID, nonce
	return r.used, r.err
}

func TestHMACAuthenticatorCanonicalRequestAndReplayProtection(t *testing.T) {
	now := time.Date(2026, 10, 29, 14, 0, 0, 0, time.UTC)
	verifier := &hmacVerifierStub{identity: HMACIdentity{Principal: Principal{Type: PrincipalService, ID: "service-1", TenantID: "tenant-1"}, CredentialID: "key-1", Provider: "kms", Assurance: 2}}
	replay := &hmacReplayStub{used: true}
	authenticator, err := NewHMACAuthenticator(verifier, replay, WithHMACClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	result := authenticator.Authenticate(context.Background(), AuthRequest{TenantID: "tenant-1", AppID: "app-1", Credentials: []Credential{{
		Kind: CredentialHMAC, Value: "signature", Attributes: map[string]string{
			"key_id": "key-1", "nonce": "nonce-1", "signed_at": now.Format(time.RFC3339Nano), "method": "post", "path": "/v1/orders", "query": "a=1&b=2", "body_digest": "sha256:abc",
		},
	}}})
	if result.Status != AuthAuthenticated || verifier.input.Method != "POST" || len(verifier.canon) == 0 || replay.key != "key-1" || replay.nonce != "nonce-1" {
		t.Fatalf("result=%#v input=%#v canonical=%s replay=%#v", result, verifier.input, verifier.canon, replay)
	}
	if result.SecurityContext.Credential.Evidence[0].VerificationID != "nonce-1" {
		t.Fatalf("evidence=%#v", result.SecurityContext.Credential.Evidence)
	}
}

func TestHMACAuthenticatorRejectsStaleAndReplayedRequests(t *testing.T) {
	now := time.Date(2026, 10, 29, 14, 0, 0, 0, time.UTC)
	request := func(at time.Time) AuthRequest {
		return AuthRequest{TenantID: "tenant-1", Credentials: []Credential{{Kind: CredentialHMAC, Value: "signature", Attributes: map[string]string{
			"key_id": "key-1", "nonce": "nonce-1", "signed_at": at.Format(time.RFC3339Nano), "method": "GET", "path": "/", "body_digest": "sha256:empty",
		}}}}
	}
	verifier := &hmacVerifierStub{identity: HMACIdentity{Principal: Principal{Type: PrincipalService, ID: "service-1", TenantID: "tenant-1"}, CredentialID: "key-1", Assurance: 1}}
	replay := &hmacReplayStub{used: true}
	authenticator, _ := NewHMACAuthenticator(verifier, replay, WithHMACClock(func() time.Time { return now }))
	if result := authenticator.Authenticate(context.Background(), request(now.Add(-6*time.Minute))); result.Status != AuthRejected || !errors.Is(result.Err, ErrInvalidCredentials) {
		t.Fatalf("stale result=%#v", result)
	}
	replay.used = false
	if result := authenticator.Authenticate(context.Background(), request(now)); result.Status != AuthRejected || !errors.Is(result.Err, ErrInvalidCredentials) {
		t.Fatalf("replay result=%#v", result)
	}
	replay.err = errors.New("store down")
	if result := authenticator.Authenticate(context.Background(), request(now)); result.Status != AuthRejected || !errors.Is(result.Err, ErrAuthenticationUnavailable) {
		t.Fatalf("unavailable result=%#v", result)
	}
}

func TestHMACAuthenticatorUnifiedReplayProtector(t *testing.T) {
	now := time.Date(2026, 10, 29, 14, 0, 0, 0, time.UTC)
	verifier := &hmacVerifierStub{identity: HMACIdentity{Principal: Principal{Type: PrincipalService, ID: "service-1", TenantID: "tenant-1"}, CredentialID: "key-1", Assurance: 1}}
	var namespace, key string
	protector := replay.ProtectorFunc(func(_ context.Context, n, k string, expiresAt time.Time) (bool, error) {
		namespace, key = n, k
		if !expiresAt.Equal(now.Add(5 * time.Minute)) {
			t.Fatalf("expiresAt=%v", expiresAt)
		}
		return true, nil
	})
	authenticator, err := NewHMACAuthenticatorWithReplayProtector(verifier, protector, WithHMACClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	request := AuthRequest{TenantID: "tenant-1", Credentials: []Credential{{Kind: CredentialHMAC, Value: "signature", Attributes: map[string]string{
		"key_id": "key-1", "nonce": "nonce-1", "signed_at": now.Format(time.RFC3339Nano), "method": "GET", "path": "/", "body_digest": "sha256:empty",
	}}}}
	if result := authenticator.Authenticate(context.Background(), request); result.Status != AuthAuthenticated {
		t.Fatalf("result=%#v", result)
	}
	if namespace != replay.NamespaceHMACNonce || key == "" || key == "nonce-1" {
		t.Fatalf("namespace=%q key=%q", namespace, key)
	}
}
