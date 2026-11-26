package clientassertion

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	root "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/keyring"
	"github.com/watertreestar/authz-sdk/replay"
	"testing"
	"time"
)

type keys struct{ key crypto.PublicKey }

func (k keys) ResolveClientKey(context.Context, string, string, keyring.Algorithm) (crypto.PublicKey, error) {
	return k.key, nil
}

func TestVerifyPrivateKeyJWTWithUnifiedReplayProtector(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Unix(1700000000, 0)
	reserved := true
	protector := replay.ProtectorFunc(func(_ context.Context, namespace, key string, expiresAt time.Time) (bool, error) {
		if namespace != replay.NamespacePrivateKeyJWT || key == "" || !expiresAt.Equal(now.Add(30*time.Second)) {
			t.Fatalf("namespace=%q key=%q expiresAt=%v", namespace, key, expiresAt)
		}
		return reserved, nil
	})
	verifier, err := NewVerifier(Config{Audience: "aud", AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA}, Keys: keys{public}, Clients: clients{root.Client{ID: "c", Enabled: true}}, ReplayProtector: protector, MaxTTL: time.Minute, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	raw := assertion(t, private, claims{Issuer: "c", Subject: "c", Audience: audience{"aud"}, IssuedAt: now.Unix(), ExpiresAt: now.Add(30 * time.Second).Unix(), TokenID: "j"})
	input := root.ClientCredential{ClientID: "c", Type: CredentialType, Value: raw}
	if _, err = verifier.VerifyClientCredential(context.Background(), input); err != nil {
		t.Fatal(err)
	}
	reserved = false
	if _, err = verifier.VerifyClientCredential(context.Background(), input); !errors.Is(err, ErrReplay) {
		t.Fatalf("err=%v", err)
	}
}

type clients struct{ client root.Client }

func (c clients) ResolveClient(context.Context, string) (root.Client, error) { return c.client, nil }
func assertion(t *testing.T, private ed25519.PrivateKey, c claims) string {
	t.Helper()
	h, _ := json.Marshal(header{Algorithm: "EdDSA", KeyID: "k", Type: "JWT"})
	p, _ := json.Marshal(c)
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	sig := ed25519.Sign(private, []byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}
func TestVerifyPrivateKeyJWTAndReplay(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Unix(1700000000, 0)
	replayed := false
	v, err := NewVerifier(Config{Audience: "https://as/token", AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA}, Keys: keys{public}, Clients: clients{root.Client{ID: "c", Enabled: true}}, Replay: ReplayValidatorFunc(func(context.Context, string, string, time.Time) error {
		if replayed {
			return errors.New("used")
		}
		replayed = true
		return nil
	}), MaxTTL: time.Minute, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	raw := assertion(t, private, claims{Issuer: "c", Subject: "c", Audience: audience{"https://as/token"}, IssuedAt: now.Unix(), ExpiresAt: now.Add(30 * time.Second).Unix(), TokenID: "j"})
	client, err := v.VerifyClientCredential(context.Background(), root.ClientCredential{ClientID: "c", Type: CredentialType, Value: raw})
	if err != nil || client.ID != "c" {
		t.Fatalf("client=%+v err=%v", client, err)
	}
	_, err = v.VerifyClientCredential(context.Background(), root.ClientCredential{ClientID: "c", Type: CredentialType, Value: raw})
	if !errors.Is(err, ErrReplay) {
		t.Fatalf("expected replay, got %v", err)
	}
}
func TestRejectAlgorithmAndAudience(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	v, _ := NewVerifier(Config{Audience: "expected", AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA}, Keys: keys{public}, Clients: clients{root.Client{ID: "c", Enabled: true}}, Replay: ReplayValidatorFunc(func(context.Context, string, string, time.Time) error { return nil }), MaxTTL: time.Minute, Clock: func() time.Time { return now }})
	raw := assertion(t, private, claims{Issuer: "c", Subject: "c", Audience: audience{"wrong"}, IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Second).Unix(), TokenID: "j"})
	_, err := v.VerifyClientCredential(context.Background(), root.ClientCredential{ClientID: "c", Type: CredentialType, Value: raw})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected invalid, got %v", err)
	}
}

func TestVerifyRS256AndRejectDuplicateClaims(t *testing.T) {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	replay := ReplayValidatorFunc(func(context.Context, string, string, time.Time) error { return nil })
	v, err := NewVerifier(Config{Audience: "aud", AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmRS256}, Keys: keys{&private.PublicKey}, Clients: clients{root.Client{ID: "c", Enabled: true}}, Replay: replay, MaxTTL: time.Minute, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	h, _ := json.Marshal(header{Algorithm: "RS256", KeyID: "k", Type: "JWT"})
	c, _ := json.Marshal(claims{Issuer: "c", Subject: "c", Audience: audience{"aud"}, IssuedAt: now.Unix(), ExpiresAt: now.Add(30 * time.Second).Unix(), TokenID: "j"})
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, private, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	raw := input + "." + base64.RawURLEncoding.EncodeToString(sig)
	if _, err = v.VerifyClientCredential(context.Background(), root.ClientCredential{ClientID: "c", Type: CredentialType, Value: raw}); err != nil {
		t.Fatal(err)
	}
	duplicatePayload := []byte(`{"iss":"c","iss":"c","sub":"c","aud":"aud","exp":1700000030,"iat":1700000000,"jti":"x"}`)
	badInput := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(duplicatePayload)
	digest = sha256.Sum256([]byte(badInput))
	sig, _ = rsa.SignPKCS1v15(rand.Reader, private, crypto.SHA256, digest[:])
	_, err = v.VerifyClientCredential(context.Background(), root.ClientCredential{ClientID: "c", Type: CredentialType, Value: badInput + "." + base64.RawURLEncoding.EncodeToString(sig)})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected duplicate rejection, got %v", err)
	}
}

func TestVerifierConfigurationValidation(t *testing.T) {
	if _, err := NewVerifier(Config{}); err == nil {
		t.Fatal("expected missing configuration failure")
	}
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	base := Config{Audience: "aud", AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA}, Keys: keys{public}, Clients: clients{}, Replay: ReplayValidatorFunc(func(context.Context, string, string, time.Time) error { return nil }), MaxTTL: time.Minute}
	base.ClockSkew = -time.Second
	if _, err := NewVerifier(base); err == nil {
		t.Fatal("expected clock skew failure")
	}
	base.ClockSkew = 0
	base.AllowedAlgorithms = []keyring.Algorithm{"none"}
	if _, err := NewVerifier(base); err == nil {
		t.Fatal("expected algorithm failure")
	}
}
