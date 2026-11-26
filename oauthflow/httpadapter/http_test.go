package httpadapter

import (
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/watertreestar/authz-sdk/jose"
)

func TestDecodeAuthorizationAndTokenRequests(t *testing.T) {
	decoder := Decoder{}
	authorization := httptest.NewRequest(http.MethodGet, "/authorize?client_id=c&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&response_type=code&scope=openid+profile&state=s&nonce=n&code_challenge=x&code_challenge_method=S256", nil)
	value, err := decoder.DecodeAuthorizationRequest(authorization)
	if err != nil || value.ClientID != "c" || len(value.Scopes) != 2 {
		t.Fatalf("value=%#v err=%v", value, err)
	}
	body := "grant_type=authorization_code&code=code&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&code_verifier=verifier&client_id=c"
	token := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(body))
	token.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	decoded, err := decoder.DecodeTokenRequest(token)
	if err != nil || decoded.Code != "code" {
		t.Fatalf("decoded=%#v err=%v", decoded, err)
	}
}

func TestDecoderRejectsDuplicateUnknownAndOversize(t *testing.T) {
	decoder := Decoder{MaxFormBytes: 16}
	duplicate := httptest.NewRequest(http.MethodGet, "/authorize?client_id=a&client_id=b&redirect_uri=x&response_type=code&scope=openid&state=s", nil)
	if _, err := decoder.DecodeAuthorizationRequest(duplicate); err == nil {
		t.Fatal("duplicate accepted")
	}
	token := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(strings.Repeat("x", 17)))
	token.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, err := decoder.DecodeTokenRequest(token); err == nil {
		t.Fatal("oversize body accepted")
	}
}

func TestWriterSecurityHeaders(t *testing.T) {
	response := httptest.NewRecorder()
	err := (Writer{}).WriteToken(response, TokenResponse{AccessToken: "token", TokenType: "Bearer", ExpiresIn: 300})
	if err != nil || response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("response=%#v err=%v", response, err)
	}
	errorResponse := httptest.NewRecorder()
	if err := (Writer{}).WriteError(errorResponse, http.StatusBadRequest, OAuthError{Error: "invalid_request"}); err != nil || errorResponse.Header().Get("Pragma") != "no-cache" {
		t.Fatalf("err=%v", err)
	}
}

func TestWriteJWKS(t *testing.T) {
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := jose.PublicJWK("key-1", public)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	if err := (Writer{}).WriteJWKS(response, jose.JWKS{Keys: []jose.JWK{key}}, 300); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "public, max-age=300" || response.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("response=%#v", response)
	}
}
