package httpauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

type canonicalHTTPHMACVerifier struct{ expected []byte }

func (v canonicalHTTPHMACVerifier) VerifyHMAC(_ context.Context, _ authn.HMACRequest, canonical []byte, signature string) (authn.HMACIdentity, error) {
	if signature != "signature" || !bytes.Equal(canonical, v.expected) {
		return authn.HMACIdentity{}, authn.ErrInvalidCredentials
	}
	return authn.HMACIdentity{Principal: authn.Principal{Type: authn.PrincipalService, ID: "service-1", TenantID: "tenant-1"}, CredentialID: "key-1", Assurance: 1}, nil
}

type acceptingHTTPHMACReplay struct{}

func (acceptingHTTPHMACReplay) UseHMACNonce(context.Context, string, string, time.Time) (bool, error) {
	return true, nil
}

func TestExtractAuthRequest(t *testing.T) {
	request := httptest.NewRequest("GET", "https://example.test/orders", nil)
	request.AddCookie(&http.Cookie{Name: "sid", Value: "session-1"})
	request.Header.Set("Authorization", "Bearer token-1")
	config := RequestConfig{
		SessionCookieName:       "sid",
		ResolveExpectedAudience: func(*http.Request) (string, error) { return "orders", nil },
		ResolveTenantID:         func(*http.Request) (string, error) { return "tenant-1", nil },
		ResolveRequiredAssurance: func(*http.Request) (int, error) {
			return 2, nil
		},
		ResolveAttributes: func(*http.Request) (map[string]any, error) {
			return map[string]any{"ip": "127.0.0.1"}, nil
		},
	}
	result, err := ExtractAuthRequest(request, config)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Credentials) != 2 || result.Credentials[0].Value != "session-1" || result.Credentials[1].Value != "token-1" {
		t.Fatalf("credentials = %#v", result.Credentials)
	}
	if result.ExpectedAudience != "orders" || result.TenantID != "tenant-1" || result.RequiredAssurance != 2 || result.Attributes["ip"] != "127.0.0.1" {
		t.Fatalf("result = %#v", result)
	}
}

func TestExtractAuthRequestRejectsMalformedAuthorization(t *testing.T) {
	for _, value := range []string{"Basic abc", "Bearer", "Bearer a b", "Bearer a, Bearer b"} {
		t.Run(value, func(t *testing.T) {
			request := httptest.NewRequest("GET", "/", nil)
			request.Header.Set("Authorization", value)
			if _, err := ExtractAuthRequest(request, RequestConfig{}); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestExtractAuthRequestRejectsDuplicateAuthorization(t *testing.T) {
	request := httptest.NewRequest("GET", "/", nil)
	request.Header.Add("Authorization", "Bearer a")
	request.Header.Add("Authorization", "Bearer b")
	if _, err := ExtractAuthRequest(request, RequestConfig{}); err == nil {
		t.Fatal("expected error")
	}
}

func TestExtractAuthRequestAPIKeyAndMTLS(t *testing.T) {
	certificate := &x509.Certificate{Raw: []byte("verified-cert"), Subject: pkix.Name{CommonName: "client"}, SerialNumber: big.NewInt(42)}
	request := httptest.NewRequest("GET", "/", nil)
	request.Header.Set("X-API-Key", "key")
	request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: []byte("unverified")}}, VerifiedChains: [][]*x509.Certificate{{certificate}}}
	result, err := ExtractAuthRequest(request, RequestConfig{APIKeyHeaderName: "X-API-Key", ExtractVerifiedClientCertificate: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Credentials) != 2 || result.Credentials[0].Kind != authn.CredentialAPIKey || result.Credentials[1].Kind != authn.CredentialMTLS {
		t.Fatalf("credentials = %#v", result.Credentials)
	}
	digest := sha256.Sum256(certificate.Raw)
	if result.Credentials[1].Value != hex.EncodeToString(digest[:]) || result.Credentials[1].Attributes["common_name"] != "client" {
		t.Fatalf("mtls credential = %#v", result.Credentials[1])
	}
}

func TestExtractAuthRequestIgnoresUnverifiedCertificate(t *testing.T) {
	request := httptest.NewRequest("GET", "/", nil)
	request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: []byte("unverified")}}}
	result, err := ExtractAuthRequest(request, RequestConfig{ExtractVerifiedClientCertificate: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Credentials) != 0 {
		t.Fatalf("credentials = %#v", result.Credentials)
	}
}

func TestExtractAuthRequestRejectsDuplicateAPIKey(t *testing.T) {
	request := httptest.NewRequest("GET", "/", nil)
	request.Header.Add("X-API-Key", "a")
	request.Header.Add("X-API-Key", "b")
	if _, err := ExtractAuthRequest(request, RequestConfig{APIKeyHeaderName: "X-API-Key"}); err == nil {
		t.Fatal("expected error")
	}
}

func TestExtractAuthRequestPropagatesResolverError(t *testing.T) {
	want := errors.New("tenant lookup failed")
	request := httptest.NewRequest("GET", "/", nil)
	_, err := ExtractAuthRequest(request, RequestConfig{ResolveTenantID: func(*http.Request) (string, error) { return "", want }})
	if !errors.Is(err, want) {
		t.Fatalf("error = %v", err)
	}
}

func TestExtractAuthRequestBindsHMACToActualHTTPRequest(t *testing.T) {
	body := `{"amount":42}`
	request := httptest.NewRequest(http.MethodPost, "https://api.test/v1/orders/a%2Fb?z=2&a=3&a=1", strings.NewReader(body))
	request.Header.Set("X-HMAC-Key-ID", "key-1")
	request.Header.Set("X-HMAC-Nonce", "nonce-1")
	request.Header.Set("X-HMAC-Signed-At", "2026-10-30T08:00:00Z")
	request.Header.Set("X-HMAC-Signature", "signature")

	result, err := ExtractAuthRequest(request, RequestConfig{HMAC: &HMACRequestConfig{}})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Credentials) != 1 || result.Credentials[0].Kind != authn.CredentialHMAC {
		t.Fatalf("credentials=%#v", result.Credentials)
	}
	credential := result.Credentials[0]
	digest := sha256.Sum256([]byte(body))
	if credential.Value != "signature" || credential.Attributes["method"] != http.MethodPost || credential.Attributes["path"] != "/v1/orders/a%2Fb" ||
		credential.Attributes["query"] != "z=2&a=3&a=1" || credential.Attributes["body_digest"] != "sha256:"+hex.EncodeToString(digest[:]) {
		t.Fatalf("credential=%#v", credential)
	}
	restored, err := io.ReadAll(request.Body)
	if err != nil || string(restored) != body {
		t.Fatalf("restored=%q err=%v", restored, err)
	}
}

func TestExtractAuthRequestRejectsInvalidHMACTransport(t *testing.T) {
	valid := func() *http.Request {
		request := httptest.NewRequest(http.MethodPost, "https://api.test/orders", strings.NewReader("body"))
		request.Header.Set("X-HMAC-Key-ID", "key-1")
		request.Header.Set("X-HMAC-Nonce", "nonce-1")
		request.Header.Set("X-HMAC-Signed-At", "2026-10-30T08:00:00Z")
		request.Header.Set("X-HMAC-Signature", "signature")
		return request
	}

	duplicate := valid()
	duplicate.Header.Add("X-HMAC-Nonce", "nonce-2")
	if _, err := ExtractAuthRequest(duplicate, RequestConfig{HMAC: &HMACRequestConfig{}}); !errors.Is(err, authn.ErrCredentialConflict) {
		t.Fatalf("duplicate err=%v", err)
	}

	missing := valid()
	missing.Header.Del("X-HMAC-Key-ID")
	if _, err := ExtractAuthRequest(missing, RequestConfig{HMAC: &HMACRequestConfig{}}); !errors.Is(err, authn.ErrInvalidCredentials) {
		t.Fatalf("missing err=%v", err)
	}

	tooLarge := valid()
	if _, err := ExtractAuthRequest(tooLarge, RequestConfig{HMAC: &HMACRequestConfig{MaxBodyBytes: 3}}); !errors.Is(err, authn.ErrInvalidCredentials) {
		t.Fatalf("body limit err=%v", err)
	}

	if _, err := ExtractAuthRequest(valid(), RequestConfig{HMAC: &HMACRequestConfig{MaxBodyBytes: -1}}); !errors.Is(err, sdkerr.ErrInvalidConfiguration) {
		t.Fatalf("configuration err=%v", err)
	}
}

func TestHTTPHMACSignatureCannotBeReplayedAgainstDifferentRequest(t *testing.T) {
	now := time.Date(2026, 10, 30, 8, 0, 0, 0, time.UTC)
	body := "original-body"
	digest := sha256.Sum256([]byte(body))
	expected, err := json.Marshal(authn.HMACRequest{
		KeyID: "key-1", Nonce: "nonce-1", SignedAt: now.Format(time.RFC3339Nano), Method: http.MethodPost,
		Path: "/orders", Query: "a=1", BodyDigest: "sha256:" + hex.EncodeToString(digest[:]),
	})
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := authn.NewHMACAuthenticator(canonicalHTTPHMACVerifier{expected: expected}, acceptingHTTPHMACReplay{}, authn.WithHMACClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	makeRequest := func(method, target, requestBody string) *http.Request {
		request := httptest.NewRequest(method, target, strings.NewReader(requestBody))
		request.Header.Set("X-HMAC-Key-ID", "key-1")
		request.Header.Set("X-HMAC-Nonce", "nonce-1")
		request.Header.Set("X-HMAC-Signed-At", now.Format(time.RFC3339Nano))
		request.Header.Set("X-HMAC-Signature", "signature")
		return request
	}
	authenticate := func(request *http.Request) authn.AuthResult {
		extracted, extractErr := ExtractAuthRequest(request, RequestConfig{TenantID: "tenant-1", HMAC: &HMACRequestConfig{}})
		if extractErr != nil {
			t.Fatalf("extract: %v", extractErr)
		}
		return authenticator.Authenticate(context.Background(), extracted)
	}
	if result := authenticate(makeRequest(http.MethodPost, "https://api.test/orders?a=1", body)); result.Status != authn.AuthAuthenticated {
		t.Fatalf("baseline result=%#v", result)
	}
	for _, request := range []*http.Request{
		makeRequest(http.MethodDelete, "https://api.test/orders?a=1", body),
		makeRequest(http.MethodPost, "https://api.test/admin?a=1", body),
		makeRequest(http.MethodPost, "https://api.test/orders?a=2", body),
		makeRequest(http.MethodPost, "https://api.test/orders?a=1", "changed-body"),
	} {
		if result := authenticate(request); result.Status != authn.AuthRejected || !errors.Is(result.Err, authn.ErrInvalidCredentials) {
			t.Fatalf("tampered request accepted: %#v", result)
		}
	}
}
