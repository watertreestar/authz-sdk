package password

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/watertreestar/authz-sdk/credential"
)

type pepperStore struct {
	active string
	values map[string][]byte
}

func (s *pepperStore) ActivePepper(context.Context) (Pepper, error) {
	return s.PepperByID(context.Background(), s.active)
}

func (s *pepperStore) PepperByID(_ context.Context, id string) (Pepper, error) {
	value, ok := s.values[id]
	if !ok {
		return Pepper{}, errors.New("missing")
	}
	return Pepper{ID: id, Value: value}, nil
}

func fastParams() Params {
	return Params{Memory: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}
}

func TestHashVerifyAndPepperRotation(t *testing.T) {
	store := &pepperStore{active: "p1", values: map[string][]byte{
		"p1": []byte("0123456789abcdef0123456789abcdef"),
		"p2": []byte("abcdef0123456789abcdef0123456789"),
	}}
	hasher, err := NewHasher(fastParams(), store)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := hasher.Hash(context.Background(), []byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	if verifier.Scheme != Scheme || verifier.KeyID != "p1" || strings.Contains(verifier.Value, "correct") {
		t.Fatalf("verifier = %#v", verifier)
	}

	result, err := hasher.Verify(context.Background(), []byte("correct horse battery staple"), verifier)
	if err != nil || !result.Valid || result.NeedsRehash {
		t.Fatalf("verify = %#v, %v", result, err)
	}
	result, err = hasher.Verify(context.Background(), []byte("wrong"), verifier)
	if err != nil || result.Valid {
		t.Fatalf("wrong password = %#v, %v", result, err)
	}

	store.active = "p2"
	result, err = hasher.Verify(context.Background(), []byte("correct horse battery staple"), verifier)
	if err != nil || !result.Valid || !result.NeedsRehash {
		t.Fatalf("rotated pepper = %#v, %v", result, err)
	}
}

func TestUnpepperedHasherIsExplicit(t *testing.T) {
	hasher, err := NewUnpepperedHasher(fastParams())
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := hasher.Hash(context.Background(), []byte("password"))
	if err != nil {
		t.Fatal(err)
	}
	result, err := hasher.Verify(context.Background(), []byte("password"), verifier)
	if err != nil || !result.Valid || result.NeedsRehash || verifier.KeyID != "" {
		t.Fatalf("verify = %#v, %#v, %v", result, verifier, err)
	}
}

func TestMalformedAndBoundedVerifier(t *testing.T) {
	hasher, _ := NewUnpepperedHasher(fastParams())
	tests := []struct {
		value string
		want  error
	}{
		{"garbage", ErrMalformedVerifier},
		{"$argon2id$v=19$m=999999999,t=1,p=1$-$MDEyMzQ1Njc4OWFiY2RlZg$MDEyMzQ1Njc4OWFiY2RlZg", ErrInvalidParameters},
		{"$argon2id$v=19$m=8192,t=1,p=1$-$bad*$bad*", ErrMalformedVerifier},
	}
	for _, test := range tests {
		_, err := hasher.Verify(context.Background(), []byte("x"), credential.Verifier{Scheme: Scheme, Value: test.value})
		if !errors.Is(err, test.want) {
			t.Fatalf("%q: got %v, want %v", test.value, err, test.want)
		}
	}
	if _, err := NewHasher(fastParams(), nil); err == nil {
		t.Fatal("nil pepper provider accepted")
	}
}

func TestNeedsRehashForParameters(t *testing.T) {
	hasher, _ := NewUnpepperedHasher(fastParams())
	verifier, _ := hasher.Hash(context.Background(), []byte("password"))
	params := fastParams()
	params.Iterations = 2
	stronger, _ := NewUnpepperedHasher(params)
	needs, err := stronger.NeedsRehash(context.Background(), verifier)
	if err != nil || !needs {
		t.Fatalf("needs rehash = %v, %v", needs, err)
	}
}

func FuzzVerify(f *testing.F) {
	f.Add("garbage")
	f.Add("$argon2id$v=19$m=8192,t=1,p=1$-$MDEyMzQ1Njc4OWFiY2RlZg$MDEyMzQ1Njc4OWFiY2RlZg")
	hasher, _ := NewUnpepperedHasher(fastParams())
	f.Fuzz(func(t *testing.T, encoded string) {
		_, _ = hasher.Verify(context.Background(), []byte("password"), credential.Verifier{Scheme: Scheme, Value: encoded})
	})
}
