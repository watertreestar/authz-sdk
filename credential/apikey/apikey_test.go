package apikey

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	root "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/credential"
)

type keyStore struct {
	active string
	keys   map[string][]byte
}

func (s *keyStore) ActiveDigestKey(context.Context) (DigestKey, error) {
	return s.DigestKeyByID(context.Background(), s.active)
}

func (s *keyStore) DigestKeyByID(_ context.Context, id string) (DigestKey, error) {
	key, ok := s.keys[id]
	if !ok {
		return DigestKey{}, errors.New("missing")
	}
	return DigestKey{ID: id, Value: key}, nil
}

type recordStore struct{ record credential.Record }

func (s recordStore) ResolveCredential(_ context.Context, kind credential.Kind, publicID string) (credential.Record, error) {
	if s.record.Kind != kind || s.record.PublicID != publicID {
		return credential.Record{}, credential.ErrCredentialMissing
	}
	return s.record, nil
}

type clientStore struct{ client root.Client }

func (s clientStore) ResolveClient(context.Context, string) (root.Client, error) {
	return s.client, nil
}

func testKeys() *keyStore {
	return &keyStore{active: "h1", keys: map[string][]byte{"h1": []byte("0123456789abcdef0123456789abcdef")}}
}

func TestGenerateVerifyAndNoPlaintextInRecord(t *testing.T) {
	keys := testKeys()
	generator, _ := NewAPIKeyGenerator(keys)
	issued, err := generator.Generate(context.Background(), "cred-1", credential.SubjectRef{Type: credential.SubjectService, ID: "svc", TenantID: "t1"}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(issued.Plaintext, "ak_") || strings.Contains(issued.Record.Verifier.Value, issued.Plaintext) {
		t.Fatalf("issued = %#v", issued)
	}
	if err := Verify(context.Background(), issued.Plaintext, issued.Record, keys, time.Now()); err != nil {
		t.Fatal(err)
	}
	replacement := "A"
	if strings.HasSuffix(issued.Plaintext, replacement) {
		replacement = "B"
	}
	tampered := issued.Plaintext[:len(issued.Plaintext)-1] + replacement
	if err := Verify(context.Background(), tampered, issued.Record, keys, time.Now()); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("tampered = %v", err)
	}
	second, _ := generator.Generate(context.Background(), "cred-2", issued.Record.Subject, time.Time{})
	if issued.Plaintext == second.Plaintext || issued.Record.PublicID == second.Record.PublicID {
		t.Fatal("generator repeated a credential")
	}
}

func TestAPIKeyVerifierAdapter(t *testing.T) {
	keys := testKeys()
	generator, _ := NewAPIKeyGenerator(keys)
	issued, _ := generator.Generate(context.Background(), "cred-1", credential.SubjectRef{Type: credential.SubjectService, ID: "svc", TenantID: "t1"}, time.Time{})
	verifier, err := NewAPIKeyVerifier(recordStore{issued.Record}, keys, 2)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := verifier.VerifyAPIKey(context.Background(), issued.Plaintext)
	if err != nil || identity.Principal.ID != "svc" || identity.Principal.TenantID != "t1" || identity.Assurance != 2 {
		t.Fatalf("identity = %#v, %v", identity, err)
	}
	issued.Record.Status = credential.StatusRevoked
	revoked, _ := NewAPIKeyVerifier(recordStore{issued.Record}, keys, 1)
	if _, err := revoked.VerifyAPIKey(context.Background(), issued.Plaintext); !errors.Is(err, authn.ErrInvalidCredentials) {
		t.Fatalf("revoked = %v", err)
	}
}

func TestClientCredentialVerifierAdapter(t *testing.T) {
	keys := testKeys()
	generator, _ := NewClientSecretGenerator(keys)
	issued, _ := generator.Generate(context.Background(), "cred-1", credential.SubjectRef{Type: credential.SubjectService, ID: "client-1", TenantID: "t1"}, time.Time{})
	client := root.Client{ID: "client-1", TenantID: "t1", Enabled: true}
	verifier, err := NewClientCredentialVerifier(recordStore{issued.Record}, clientStore{client}, keys)
	if err != nil {
		t.Fatal(err)
	}
	got, err := verifier.VerifyClientCredential(context.Background(), root.ClientCredential{ClientID: "client-1", Type: "client_secret", Value: issued.Plaintext})
	if err != nil || got.ID != client.ID {
		t.Fatalf("client = %#v, %v", got, err)
	}
	if _, err := verifier.VerifyClientCredential(context.Background(), root.ClientCredential{ClientID: "other", Value: issued.Plaintext}); !errors.Is(err, root.ErrInvalidClientCredentials) {
		t.Fatalf("wrong client = %v", err)
	}
}

func TestExpiredAndUnavailableKey(t *testing.T) {
	keys := testKeys()
	generator, _ := NewAPIKeyGenerator(keys)
	issued, _ := generator.Generate(context.Background(), "cred-1", credential.SubjectRef{Type: credential.SubjectService, ID: "svc"}, time.Now().Add(time.Minute))
	if err := Verify(context.Background(), issued.Plaintext, issued.Record, keys, issued.Record.ExpiresAt); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expired = %v", err)
	}
	delete(keys.keys, "h1")
	if err := Verify(context.Background(), issued.Plaintext, issued.Record, keys, time.Now()); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("unavailable = %v", err)
	}
}

func TestConstructorAndAdapterFailures(t *testing.T) {
	keys := testKeys()
	if _, err := NewAPIKeyGenerator(nil); err == nil {
		t.Fatal("nil generator provider accepted")
	}
	if _, err := NewAPIKeyVerifier(nil, keys, 1); err == nil {
		t.Fatal("nil record resolver accepted")
	}
	if _, err := NewAPIKeyVerifier(recordStore{}, keys, -1); err == nil {
		t.Fatal("negative assurance accepted")
	}
	if _, err := NewClientCredentialVerifier(recordStore{}, nil, keys); err == nil {
		t.Fatal("nil client resolver accepted")
	}

	generator, _ := NewAPIKeyGenerator(keys)
	issued, _ := generator.Generate(context.Background(), "cred", credential.SubjectRef{Type: credential.SubjectService, ID: "svc"}, time.Time{})
	verifier, _ := NewAPIKeyVerifier(recordStore{issued.Record}, keys, 1)
	if _, err := verifier.VerifyAPIKey(context.Background(), "bad"); !errors.Is(err, authn.ErrInvalidCredentials) {
		t.Fatalf("malformed adapter key = %v", err)
	}
	delete(keys.keys, "h1")
	if _, err := verifier.VerifyAPIKey(context.Background(), issued.Plaintext); !errors.Is(err, authn.ErrAuthenticationUnavailable) {
		t.Fatalf("provider failure = %v", err)
	}
}

func TestClientCredentialFailurePaths(t *testing.T) {
	keys := testKeys()
	generator, _ := NewClientSecretGenerator(keys)
	issued, _ := generator.Generate(context.Background(), "cred", credential.SubjectRef{Type: credential.SubjectService, ID: "client", TenantID: "t1"}, time.Time{})
	client := root.Client{ID: "client", TenantID: "t1", Enabled: true}
	verifier, _ := NewClientCredentialVerifier(recordStore{issued.Record}, clientStore{client}, keys)
	for _, input := range []root.ClientCredential{
		{Type: "password", Value: issued.Plaintext},
		{Type: "client_secret", Value: "bad"},
		{Type: "client_secret", ClientID: "other", Value: issued.Plaintext},
	} {
		if _, err := verifier.VerifyClientCredential(context.Background(), input); !errors.Is(err, root.ErrInvalidClientCredentials) {
			t.Fatalf("input %#v = %v", input, err)
		}
	}
	wrongTenant, _ := NewClientCredentialVerifier(recordStore{issued.Record}, clientStore{root.Client{ID: "client", TenantID: "t2"}}, keys)
	if _, err := wrongTenant.VerifyClientCredential(context.Background(), root.ClientCredential{Value: issued.Plaintext}); !errors.Is(err, root.ErrInvalidClientCredentials) {
		t.Fatalf("wrong tenant = %v", err)
	}
	for _, raw := range []string{"", " ak_x_y", "ak_short_short", strings.Repeat("x", 300)} {
		if _, err := PublicID(raw); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("PublicID(%q) = %v", raw, err)
		}
	}
}

func FuzzPublicID(f *testing.F) {
	f.Add("ak_AAAAAAAAAAAAAAAA_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	f.Add("garbage")
	f.Fuzz(func(t *testing.T, value string) {
		_, _ = PublicID(value)
	})
}
