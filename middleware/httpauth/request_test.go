package httpauth

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"

	"authz-sdk/authn"
)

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
