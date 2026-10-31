package example_test

import (
	resourcecore "authz-sdk/resource"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	core "authz-sdk"
	"authz-sdk/authn"

	gingateway "authz-sdk/middleware/gin"
	"authz-sdk/middleware/httpauth"
	"authz-sdk/sdkerr"

	ginframework "github.com/gin-gonic/gin"
)

type exampleMTLSVerifier struct {
	fingerprint string
	now         time.Time
}

type exampleConflictBearerVerifier struct{ now time.Time }

func (v exampleConflictBearerVerifier) VerifyBearer(_ context.Context, token, audience string) (authn.BearerIdentity, error) {
	if token != "user-token" {
		return authn.BearerIdentity{}, authn.ErrInvalidCredentials
	}
	return authn.BearerIdentity{
		Principal: authn.Principal{Type: authn.PrincipalUser, ID: "user-1", TenantID: "tenant-1"},
		Scopes:    []string{"orders:read"}, Audience: []string{audience}, ExpiresAt: v.now.Add(time.Hour), AuthenticatedAt: v.now,
		Methods: []authn.AuthMethod{authn.MethodPassword}, Assurance: 1,
	}, nil
}

func (v exampleMTLSVerifier) VerifyMTLS(_ context.Context, fingerprint string, attributes map[string]string) (authn.MTLSIdentity, error) {
	if fingerprint != v.fingerprint || attributes["common_name"] != "service.example" {
		return authn.MTLSIdentity{}, authn.ErrInvalidCredentials
	}
	return authn.MTLSIdentity{
		Principal:       authn.Principal{Type: authn.PrincipalService, ID: "service-1", TenantID: "tenant-1"},
		CredentialID:    "certificate-1",
		AuthenticatedAt: v.now,
		Assurance:       3,
	}, nil
}

func TestVerifiedMTLSCertificateThroughProtectedHandler(t *testing.T) {
	now := time.Date(2026, 10, 31, 18, 0, 0, 0, time.UTC)
	certificate := newExampleClientCertificate(t, now)
	fingerprintBytes := sha256.Sum256(certificate.Raw)
	fingerprint := hex.EncodeToString(fingerprintBytes[:])
	mtls, err := authn.NewMTLSAuthenticator(exampleMTLSVerifier{fingerprint: fingerprint, now: now})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := authn.NewManagerWithOptions(authn.ModeFirst, []authn.Authenticator{mtls}, authn.WithManagerClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	pipeline, err := core.NewAuthorizationPipeline(allowAuthorizer{}, nil, core.WithAuthorizationClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	handler := httpauth.Authentication(manager, httpauth.RequestConfig{TenantID: "tenant-1", ExtractVerifiedClientCertificate: true})(
		httpauth.RequireSecurity(pipeline, "orders:read", func(*http.Request) (resourcecore.Resource, error) {
			return resourcecore.Resource{Kind: "order", ID: "order-1", TenantID: "tenant-1", AppID: "orders-api"}, nil
		}, authn.StepUpRequirement{})(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			security, ok := httpauth.SecurityContextFromContext(request.Context())
			if !ok || security.Principal.ID != "service-1" || security.Credential.Kind != authn.CredentialMTLS || security.Credential.CredentialID != "certificate-1" {
				t.Fatalf("mTLS security context=%#v present=%v", security, ok)
			}
			writer.WriteHeader(http.StatusNoContent)
		})))

	verified := httptest.NewRequest(http.MethodGet, "https://api.example/orders/1", nil)
	verified.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate}, VerifiedChains: [][]*x509.Certificate{{certificate}}}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, verified)
	if response.Code != http.StatusNoContent {
		t.Fatalf("verified client certificate status=%d body=%q", response.Code, response.Body.String())
	}

	unverified := httptest.NewRequest(http.MethodGet, "https://api.example/orders/1", nil)
	unverified.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate}}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, unverified)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unverified client certificate status=%d", response.Code)
	}

	bearer, err := authn.NewBearerAuthenticator(exampleConflictBearerVerifier{now: now})
	if err != nil {
		t.Fatal(err)
	}
	conflictManager, err := authn.NewManagerWithOptions(authn.ModeAny, []authn.Authenticator{mtls, bearer}, authn.WithManagerClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	var conflictErr error
	conflictHandler := httpauth.Authentication(conflictManager, httpauth.RequestConfig{
		TenantID: "tenant-1", ExpectedAudience: "orders-api", ExtractVerifiedClientCertificate: true,
	}, func(writer http.ResponseWriter, _ *http.Request, status int, err error) {
		conflictErr = err
		writer.WriteHeader(status)
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("credential conflict reached handler") }))
	conflicting := httptest.NewRequest(http.MethodGet, "https://api.example/orders/1", nil)
	conflicting.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate}, VerifiedChains: [][]*x509.Certificate{{certificate}}}
	conflicting.Header.Set("Authorization", "Bearer user-token")
	response = httptest.NewRecorder()
	conflictHandler.ServeHTTP(response, conflicting)
	if response.Code != http.StatusUnauthorized || !errors.Is(conflictErr, authn.ErrCredentialConflict) {
		t.Fatalf("mTLS/bearer conflict status=%d err=%v", response.Code, conflictErr)
	}
}

func newExampleClientCertificate(t *testing.T, now time.Time) *x509.Certificate {
	t.Helper()
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "service.example"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

func TestHMACRequestBindingThroughProtectedHandler(t *testing.T) {
	now := time.Date(2026, 10, 30, 11, 0, 0, 0, time.UTC)
	provider := newHMACProvider(now)
	authenticator, err := authn.NewHMACAuthenticator(provider, provider, authn.WithHMACClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	manager, _ := authn.NewManagerWithOptions(authn.ModeFirst, []authn.Authenticator{authenticator}, authn.WithManagerClock(func() time.Time { return now }))
	pipeline, _ := core.NewAuthorizationPipeline(allowAuthorizer{}, nil, core.WithAuthorizationClock(func() time.Time { return now }))
	var receivedBody []byte
	handler := httpauth.Authentication(manager, httpauth.RequestConfig{TenantID: "tenant-1", HMAC: &httpauth.HMACRequestConfig{}})(
		httpauth.RequireSecurity(pipeline, "orders:write", func(*http.Request) (resourcecore.Resource, error) {
			return resourcecore.Resource{Kind: "order", ID: "order-1", TenantID: "tenant-1", AppID: "orders-api"}, nil
		}, authn.StepUpRequirement{})(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			receivedBody, _ = io.ReadAll(request.Body)
			writer.WriteHeader(http.StatusNoContent)
		})))

	body := []byte(`{"status":"approved"}`)
	makeRequest := func(nonce string) *http.Request {
		request := httptest.NewRequest(http.MethodPost, "https://api.example/orders/a%2Fb?view=full&sort=asc", bytes.NewReader(body))
		envelope := authn.HMACRequest{
			KeyID: "service-key", Nonce: nonce, SignedAt: now.Format(time.RFC3339Nano), Method: request.Method,
			Path: request.URL.EscapedPath(), Query: request.URL.RawQuery, BodyDigest: sha256Digest(body),
		}
		request.Header.Set("X-HMAC-Key-ID", envelope.KeyID)
		request.Header.Set("X-HMAC-Nonce", envelope.Nonce)
		request.Header.Set("X-HMAC-Signed-At", envelope.SignedAt)
		request.Header.Set("X-HMAC-Signature", provider.sign(envelope))
		return request
	}

	request := makeRequest("nonce-success")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || !bytes.Equal(receivedBody, body) {
		t.Fatalf("status=%d body=%q", response.Code, receivedBody)
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, makeRequest("nonce-replay"))
	if response.Code != http.StatusNoContent {
		t.Fatalf("initial replay request status=%d", response.Code)
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, makeRequest("nonce-replay"))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("replayed nonce status=%d", response.Code)
	}

	tests := []struct {
		name   string
		mutate func(*http.Request)
	}{
		{name: "method", mutate: func(request *http.Request) { request.Method = http.MethodPut }},
		{name: "path", mutate: func(request *http.Request) { request.URL.Path = "/orders/other"; request.URL.RawPath = "" }},
		{name: "query", mutate: func(request *http.Request) { request.URL.RawQuery = "sort=asc&view=full" }},
		{name: "body", mutate: func(request *http.Request) {
			request.Body = io.NopCloser(bytes.NewReader([]byte(`{"status":"rejected"}`)))
		}},
	}
	for index, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := makeRequest(fmt.Sprintf("nonce-tamper-%d", index))
			test.mutate(request)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("tampered request status=%d", response.Code)
			}
		})
	}
}

func TestCookieCSRFAndGinRouterBoundaries(t *testing.T) {
	ginframework.SetMode(ginframework.TestMode)
	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	policy := httpauth.DefaultSessionCookiePolicy("__Host-session")
	cookie, err := httpauth.NewSessionCookie(policy, "session-1", now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.Domain != "" || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("unsafe cookie: %#v", cookie)
	}
	csrf := gingateway.CSRF(httpauth.CSRFConfig{
		SessionCookieName: policy.Name, AllowedOrigins: []string{"https://app.example"},
		Verifier: httpauth.CSRFTokenVerifierFunc(func(_ context.Context, sessionID, token string) error {
			if sessionID != "session-1" || token != "csrf-for-session-1" {
				return httpauth.ErrCSRFRejected
			}
			return nil
		}),
	})
	engine := ginframework.New()
	engine.Use(csrf)
	engine.POST("/change", func(ctx *ginframework.Context) { ctx.Status(http.StatusNoContent) })

	request := func() *http.Request {
		value := httptest.NewRequest(http.MethodPost, "https://api.example/change", nil)
		value.AddCookie(cookie)
		value.Header.Set("Origin", "https://app.example")
		value.Header.Set("X-CSRF-Token", "csrf-for-session-1")
		return value
	}
	assertStatus := func(name string, value *http.Request, want int) {
		t.Helper()
		response := httptest.NewRecorder()
		engine.ServeHTTP(response, value)
		if response.Code != want {
			t.Fatalf("%s status=%d want=%d body=%q", name, response.Code, want, response.Body.String())
		}
	}
	assertStatus("valid session", request(), http.StatusNoContent)
	missingOrigin := request()
	missingOrigin.Header.Del("Origin")
	assertStatus("missing origin", missingOrigin, http.StatusForbidden)
	wrongOrigin := request()
	wrongOrigin.Header.Set("Origin", "https://evil.example")
	assertStatus("wrong origin", wrongOrigin, http.StatusForbidden)
	wrongToken := request()
	wrongToken.Header.Set("X-CSRF-Token", "csrf-for-other-session")
	assertStatus("wrong token", wrongToken, http.StatusForbidden)
	duplicateHeader := request()
	duplicateHeader.Header.Add("X-CSRF-Token", "second-token")
	assertStatus("duplicate header", duplicateHeader, http.StatusForbidden)
	duplicateCookie := request()
	duplicateCookie.Header.Set("Cookie", policy.Name+"=session-1; "+policy.Name+"=session-2")
	assertStatus("duplicate cookie", duplicateCookie, http.StatusForbidden)
	headerOnly := httptest.NewRequest(http.MethodPost, "https://api.example/change", nil)
	headerOnly.Header.Set("Authorization", "Bearer header-only-token")
	assertStatus("header-only bearer", headerOnly, http.StatusNoContent)

	registry := core.NewRegistry()
	if err := registry.RegisterCapability(core.Capability{Code: "orders", Name: "Orders"}); err != nil {
		t.Fatal(err)
	}
	if err := registry.RegisterPermission(core.Permission{Code: "orders:read", Name: "Read orders", Capability: "orders"}); err != nil {
		t.Fatal(err)
	}
	routerEngine := ginframework.New()
	called := []string{}
	router, err := gingateway.NewRouter(routerEngine.Group("/api"), registry, func(permission string) ginframework.HandlerFunc {
		return func(ctx *ginframework.Context) { called = append(called, permission); ctx.Next() }
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := router.GET("/orders/:id", "orders:read", func(ctx *ginframework.Context) {
		called = append(called, "handler")
		ctx.Status(http.StatusNoContent)
	}); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	routerEngine.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/orders/1", nil))
	if response.Code != http.StatusNoContent || len(called) != 2 || called[0] != "orders:read" || called[1] != "handler" || len(registry.Metadata().APIs) != 1 {
		t.Fatalf("router status=%d called=%v metadata=%#v", response.Code, called, registry.Metadata().APIs)
	}

	conflictRegistry := core.NewRegistry()
	_ = conflictRegistry.RegisterCapability(core.Capability{Code: "orders", Name: "Orders"})
	_ = conflictRegistry.RegisterPermission(core.Permission{Code: "orders:read", Name: "Read orders", Capability: "orders"})
	conflictEngine := ginframework.New()
	conflictEngine.GET("/api/orders/:id", func(ctx *ginframework.Context) { ctx.Status(http.StatusOK) })
	conflictRouter, _ := gingateway.NewRouter(conflictEngine.Group("/api"), conflictRegistry, func(string) ginframework.HandlerFunc {
		return func(ctx *ginframework.Context) { ctx.Next() }
	})
	err = conflictRouter.GET("/orders/:id", "orders:read", func(ctx *ginframework.Context) {})
	if !errors.Is(err, sdkerr.ErrInvalidArgument) || len(conflictRegistry.Metadata().APIs) != 0 {
		t.Fatalf("route conflict err=%v metadata=%#v", err, conflictRegistry.Metadata().APIs)
	}
}
