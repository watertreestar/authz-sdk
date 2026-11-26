package jose

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"strings"
	"testing"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/keyring"
)

func TestIDTokenProfile(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	p := edProvider(t, now)
	issuer, verifier := newPair(t, p, &now, time.Hour, time.Hour, nil)
	c := NewIDTokenClaims("alice", "client", now.Add(-time.Minute))
	c.Nonce = "nonce"
	c.AMR = []string{"pwd"}
	c.SessionID = "session"
	raw, err := issuer.IssueIDToken(context.Background(), c, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	got, err := verifier.VerifyIDToken(context.Background(), raw, IDTokenValidation{ClientID: "client", Nonce: "nonce", MaxAge: time.Hour})
	if err != nil || got.Subject != "alice" {
		t.Fatalf("%+v %v", got, err)
	}
	for _, expected := range []IDTokenValidation{{ClientID: "other", Nonce: "nonce"}, {ClientID: "client", Nonce: "wrong"}, {ClientID: "client", Nonce: "nonce", MaxAge: time.Second}} {
		if _, err := verifier.VerifyIDToken(context.Background(), raw, expected); err == nil {
			t.Fatal("accepted invalid binding")
		}
	}
	if _, err := verifier.VerifyToken(context.Background(), raw, "client"); err == nil {
		t.Fatal("ID token accepted as access token")
	}
	access, err := issuer.IssueToken(context.Background(), core.TokenIssueRequest{Identity: identity(now), TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.VerifyIDToken(context.Background(), access.Value, IDTokenValidation{ClientID: "client"}); err == nil {
		t.Fatal("access accepted as ID token")
	}
	c.Audience = audienceClaim{"a", "b"}
	if _, err := issuer.IssueIDToken(context.Background(), c, time.Minute); err == nil {
		t.Fatal("multiple audiences")
	}
	now = now.Add(2 * time.Minute)
	if _, err := verifier.VerifyIDToken(context.Background(), raw, IDTokenValidation{ClientID: "client", Nonce: "nonce"}); err == nil {
		t.Fatal("expired")
	}
}

func TestRS256IDTokenAndKeyStatus(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &keyProvider{metadata: keyring.Key{ID: "rsa", Issuer: "issuer", Algorithm: keyring.AlgorithmRS256, Status: keyring.StatusActive, NotBefore: now.Add(-time.Minute), SignUntil: now.Add(time.Hour), VerifyUntil: now.Add(2 * time.Hour)}, signer: private, public: &private.PublicKey}
	issuer, v := newPair(t, p, &now, time.Hour, time.Hour, nil)
	raw, err := issuer.IssueIDToken(context.Background(), NewIDTokenClaims("alice", "client", now), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	expected := IDTokenValidation{ClientID: "client"}
	if _, err := v.VerifyIDToken(context.Background(), raw, expected); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(raw, ".")
	parts[1] = "e30"
	if _, err := v.VerifyIDToken(context.Background(), strings.Join(parts, "."), expected); err == nil {
		t.Fatal("tampered token")
	}
	p.metadata.Status = keyring.StatusRetired
	if _, err := v.VerifyIDToken(context.Background(), raw, expected); err != nil {
		t.Fatal("retired key must verify", err)
	}
	p.metadata.Status = keyring.StatusRevoked
	if _, err := v.VerifyIDToken(context.Background(), raw, expected); err == nil {
		t.Fatal("revoked key")
	}
}

func TestJWKS(t *testing.T) {
	ed, _, _ := ed25519.GenerateKey(rand.Reader)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	a, err := PublicJWK("ed", ed)
	if err != nil {
		t.Fatal(err)
	}
	b, err := PublicJWK("rsa", &rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(JWKS{Keys: []JWK{a, b}})
	set, err := ParseJWKS(data)
	if err != nil || len(set.Keys) != 2 {
		t.Fatal(err)
	}
	for _, k := range set.Keys {
		if _, err := k.PublicKey(); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{strings.Replace(string(data), `"keys":`, `"keys":[],"keys":`, 1), `{"keys":[{"kty":"oct","kid":"secret","use":"sig","alg":"HS256"}]}`, `{"keys":[{"kty":"OKP","kid":"ed","use":"sig","alg":"EdDSA","d":"secret"}]}`} {
		if _, err := ParseJWKS([]byte(bad)); err == nil {
			t.Fatal("accepted invalid JWKS")
		}
	}
	duplicate, _ := json.Marshal(JWKS{Keys: []JWK{a, a}})
	if _, err := ParseJWKS(duplicate); err == nil {
		t.Fatal("duplicate kid")
	}
	if _, err := PublicJWK("bad", &rsa.PublicKey{}); err == nil {
		t.Fatal("nil modulus")
	}
}
