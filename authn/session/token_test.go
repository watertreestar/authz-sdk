package session

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestGenerateOpaqueToken(t *testing.T) {
	plain1, hash1, err := GenerateOpaqueToken()
	if err != nil {
		t.Fatal(err)
	}
	plain2, hash2, err := GenerateOpaqueToken()
	if err != nil {
		t.Fatal(err)
	}
	if len(plain1) != 43 || len(plain2) != 43 {
		t.Fatalf("unexpected plaintext lengths: %d, %d", len(plain1), len(plain2))
	}
	if plain1 == plain2 || hash1 == hash2 {
		t.Fatal("generated duplicate opaque tokens")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(plain1)
	if err != nil || len(raw) != 32 {
		t.Fatalf("plaintext is not 32-byte raw base64url: len=%d err=%v", len(raw), err)
	}
	if err := (&http.Cookie{Name: "__Host-sid", Value: plain1, Path: "/", Secure: true, HttpOnly: true}).Valid(); err != nil {
		t.Fatalf("generated plaintext is not cookie-safe: %v", err)
	}
	if len(hash1) != 64 || hash1 != strings.ToLower(hash1) {
		t.Fatalf("unexpected hash format: %q", hash1)
	}
	wantHash, err := HashOpaqueToken(plain1)
	if err != nil || hash1 != wantHash {
		t.Fatalf("hash=%q want=%q err=%v", hash1, wantHash, err)
	}
	if !VerifyOpaqueToken(plain1, hash1) {
		t.Fatal("VerifyOpaqueToken rejected valid token")
	}
}

func TestHashAndVerifyOpaqueToken(t *testing.T) {
	const token = "opaque-session-token-value_123"
	pepper := []byte("server-pepper-secret")

	sum := sha256.Sum256([]byte(token))
	wantSHA := hex.EncodeToString(sum[:])

	mac := hmac.New(sha256.New, pepper)
	_, _ = mac.Write([]byte(token))
	wantHMAC := hex.EncodeToString(mac.Sum(nil))

	gotSHA1, err := HashOpaqueToken(token)
	if err != nil || gotSHA1 != wantSHA {
		t.Fatalf("HashOpaqueToken=%q want=%q err=%v", gotSHA1, wantSHA, err)
	}
	gotSHA2, err := HashOpaqueToken(token)
	if err != nil || gotSHA2 != gotSHA1 {
		t.Fatalf("non-deterministic HashOpaqueToken: %q vs %q", gotSHA1, gotSHA2)
	}

	gotHMAC1, err := HashOpaqueTokenWithKey(token, pepper)
	if err != nil || gotHMAC1 != wantHMAC {
		t.Fatalf("HashOpaqueTokenWithKey=%q want=%q err=%v", gotHMAC1, wantHMAC, err)
	}
	gotHMAC2, err := HashOpaqueTokenWithKey(token, pepper)
	if err != nil || gotHMAC2 != gotHMAC1 {
		t.Fatalf("non-deterministic HashOpaqueTokenWithKey: %q vs %q", gotHMAC1, gotHMAC2)
	}

	if !VerifyOpaqueToken(token, wantSHA) {
		t.Fatal("VerifyOpaqueToken failed on valid input")
	}
	if VerifyOpaqueToken("wrong-token", wantSHA) || VerifyOpaqueToken(token, strings.ToUpper(wantSHA)) || VerifyOpaqueToken(token, "") || VerifyOpaqueToken("", wantSHA) {
		t.Fatal("VerifyOpaqueToken accepted invalid input")
	}

	if !VerifyOpaqueTokenWithKey(token, wantHMAC, pepper) {
		t.Fatal("VerifyOpaqueTokenWithKey failed on valid input")
	}
	if VerifyOpaqueTokenWithKey("wrong-token", wantHMAC, pepper) ||
		VerifyOpaqueTokenWithKey(token, wantHMAC, []byte("other-pepper")) ||
		VerifyOpaqueTokenWithKey(token, wantHMAC, nil) ||
		VerifyOpaqueTokenWithKey(token, wantSHA, pepper) ||
		VerifyOpaqueTokenWithKey(token, "", pepper) {
		t.Fatal("VerifyOpaqueTokenWithKey accepted invalid input")
	}

	invalidTokens := []string{
		"",
		" leading",
		"trailing ",
		"mid space",
		"line\nbreak",
		"carriage\rreturn",
		"tab\tchar",
		"null\x00byte",
		"del\x7fchar",
	}
	for _, bad := range invalidTokens {
		if _, err := HashOpaqueToken(bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("HashOpaqueToken(%q) err=%v, want ErrInvalid", bad, err)
		}
		if _, err := HashOpaqueTokenWithKey(bad, pepper); !errors.Is(err, ErrInvalid) {
			t.Fatalf("HashOpaqueTokenWithKey(%q) err=%v, want ErrInvalid", bad, err)
		}
	}
	if _, err := HashOpaqueTokenWithKey(token, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil pepper err=%v, want ErrInvalid", err)
	}
	if _, err := HashOpaqueTokenWithKey(token, []byte{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty pepper err=%v, want ErrInvalid", err)
	}
}
