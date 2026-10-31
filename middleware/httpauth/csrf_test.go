package httpauth

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCSRFSafeAndHeaderOnlyRequestsPass(t *testing.T) {
	config := CSRFConfig{SessionCookieName: "sid", Verifier: CSRFTokenVerifierFunc(func(context.Context, string, string) error { return nil })}
	for _, request := range []*http.Request{
		httptest.NewRequest(http.MethodGet, "https://app.test/orders", nil),
		httptest.NewRequest(http.MethodPost, "https://app.test/orders", nil),
	} {
		called := false
		CSRF(config)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })).ServeHTTP(httptest.NewRecorder(), request)
		if !called {
			t.Fatalf("request %s did not pass", request.Method)
		}
	}
}

func TestCSRFSessionRequestValidation(t *testing.T) {
	verified := false
	config := CSRFConfig{SessionCookieName: "sid", AllowedOrigins: []string{"https://app.test"}, Verifier: CSRFTokenVerifierFunc(func(_ context.Context, sessionID, token string) error {
		verified = sessionID == "session-1" && token == "token-1"
		return nil
	})}
	request := httptest.NewRequest(http.MethodPost, "https://app.test/orders", nil)
	request.AddCookie(&http.Cookie{Name: "sid", Value: "session-1"})
	request.Header.Set("Origin", "https://app.test")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("X-CSRF-Token", "token-1")
	called := false
	response := httptest.NewRecorder()
	CSRF(config)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })).ServeHTTP(response, request)
	if !called || !verified || response.Code != http.StatusOK {
		t.Fatalf("called=%v verified=%v status=%d", called, verified, response.Code)
	}
}

func TestCSRFRejectsInvalidSessionRequests(t *testing.T) {
	base := func() *http.Request {
		request := httptest.NewRequest(http.MethodPost, "https://app.test/orders", nil)
		request.AddCookie(&http.Cookie{Name: "sid", Value: "session-1"})
		request.Header.Set("Origin", "https://app.test")
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("X-CSRF-Token", "token-1")
		return request
	}
	validVerifier := CSRFTokenVerifierFunc(func(context.Context, string, string) error { return nil })
	tests := []struct {
		name   string
		mutate func(*http.Request, *CSRFConfig)
		status int
	}{
		{name: "missing origin", mutate: func(r *http.Request, _ *CSRFConfig) { r.Header.Del("Origin") }, status: http.StatusForbidden},
		{name: "cross origin", mutate: func(r *http.Request, _ *CSRFConfig) { r.Header.Set("Origin", "https://evil.test") }, status: http.StatusForbidden},
		{name: "cross site", mutate: func(r *http.Request, _ *CSRFConfig) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, status: http.StatusForbidden},
		{name: "missing token", mutate: func(r *http.Request, _ *CSRFConfig) { r.Header.Del("X-CSRF-Token") }, status: http.StatusForbidden},
		{name: "duplicate token", mutate: func(r *http.Request, _ *CSRFConfig) { r.Header.Add("X-CSRF-Token", "other") }, status: http.StatusForbidden},
		{name: "duplicate cookie", mutate: func(r *http.Request, _ *CSRFConfig) { r.AddCookie(&http.Cookie{Name: "sid", Value: "other"}) }, status: http.StatusForbidden},
		{name: "verifier unavailable", mutate: func(_ *http.Request, c *CSRFConfig) {
			c.Verifier = CSRFTokenVerifierFunc(func(context.Context, string, string) error { return ErrCSRFUnavailable })
		}, status: http.StatusServiceUnavailable},
		{name: "verifier rejects", mutate: func(_ *http.Request, c *CSRFConfig) {
			c.Verifier = CSRFTokenVerifierFunc(func(context.Context, string, string) error { return errors.New("bad") })
		}, status: http.StatusForbidden},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := base()
			config := CSRFConfig{SessionCookieName: "sid", AllowedOrigins: []string{"https://app.test"}, Verifier: validVerifier}
			test.mutate(request, &config)
			called := false
			response := httptest.NewRecorder()
			CSRF(config)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })).ServeHTTP(response, request)
			if called || response.Code != test.status {
				t.Fatalf("called=%v status=%d", called, response.Code)
			}
		})
	}
}

func TestCSRFRejectionExposesAuditEventToHostResponder(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "https://app.test/orders", nil)
	request.AddCookie(&http.Cookie{Name: "sid", Value: "session-1"})
	request.Header.Set("X-CSRF-Token", "token-1")
	var captured *http.Request
	response := httptest.NewRecorder()
	CSRF(CSRFConfig{SessionCookieName: "sid", AllowedOrigins: []string{"https://app.test"}, Verifier: CSRFTokenVerifierFunc(func(context.Context, string, string) error { return nil })}, func(writer http.ResponseWriter, rejected *http.Request, status int, _ error) {
		captured = rejected
		writer.WriteHeader(status)
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("rejected request reached handler") })).ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || captured == nil {
		t.Fatalf("status=%d captured=%v", response.Code, captured != nil)
	}
	events, ok := AuditEventsFromContext(captured.Context())
	if !ok || len(events) != 1 || events[0].Action != "csrf.validate" || events[0].Code != "auth.csrf_rejected" {
		t.Fatalf("events=%#v", events)
	}
}

func TestCSRFFormTokenExtractorRestoresBody(t *testing.T) {
	body := "name=report&_csrf=form-token"
	request := httptest.NewRequest(http.MethodPost, "https://app.test/reports", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://app.test")
	request.AddCookie(&http.Cookie{Name: "sid", Value: "session-1"})
	verified := false
	config := CSRFConfig{
		SessionCookieName: "sid",
		TokenExtractor:    FormCSRFTokenExtractor{FieldName: "_csrf", MaxBodyBytes: 1024},
		Verifier: CSRFTokenVerifierFunc(func(_ context.Context, sessionID, token string) error {
			verified = sessionID == "session-1" && token == "form-token"
			return nil
		}),
	}
	var handlerBody string
	response := httptest.NewRecorder()
	CSRF(config)(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		value, _ := io.ReadAll(request.Body)
		handlerBody = string(value)
	})).ServeHTTP(response, request)
	if response.Code != http.StatusOK || !verified || handlerBody != body {
		t.Fatalf("status=%d verified=%v body=%q", response.Code, verified, handlerBody)
	}
}

func TestCSRFFormTokenExtractorRejectsOversizeAndAmbiguousInput(t *testing.T) {
	for _, test := range []struct {
		name      string
		body      string
		header    string
		extractor CSRFTokenExtractor
	}{
		{name: "oversize", body: "_csrf=token&padding=0123456789", extractor: FormCSRFTokenExtractor{MaxBodyBytes: 8}},
		{name: "duplicate form field", body: "_csrf=one&_csrf=two", extractor: FormCSRFTokenExtractor{}},
		{name: "header and form", body: "_csrf=form", header: "header", extractor: HeaderOrFormCSRFTokenExtractor{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "https://app.test/update", strings.NewReader(test.body))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.Header.Set("Origin", "https://app.test")
			if test.header != "" {
				request.Header.Set("X-CSRF-Token", test.header)
			}
			request.AddCookie(&http.Cookie{Name: "sid", Value: "session-1"})
			called := false
			response := httptest.NewRecorder()
			CSRF(CSRFConfig{SessionCookieName: "sid", TokenExtractor: test.extractor, Verifier: CSRFTokenVerifierFunc(func(context.Context, string, string) error { return nil })})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				called = true
			})).ServeHTTP(response, request)
			if called || response.Code != http.StatusForbidden {
				t.Fatalf("called=%v status=%d", called, response.Code)
			}
		})
	}
}

func TestCSRFUsesTrustedExternalOriginResolver(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "http://internal.service/update", nil)
	request.Host = "internal.service"
	request.Header.Set("Origin", "https://admin.example.com")
	request.Header.Set("X-CSRF-Token", "token")
	request.AddCookie(&http.Cookie{Name: "sid", Value: "session"})
	called := false
	config := CSRFConfig{
		SessionCookieName: "sid",
		ExternalOriginResolver: ExternalOriginResolverFunc(func(*http.Request) (string, error) {
			return "https://admin.example.com", nil
		}),
		Verifier: CSRFTokenVerifierFunc(func(context.Context, string, string) error { return nil }),
	}
	response := httptest.NewRecorder()
	CSRF(config)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })).ServeHTTP(response, request)
	if !called || response.Code != http.StatusOK {
		t.Fatalf("called=%v status=%d", called, response.Code)
	}
}

func TestCSRFRejectsUntrustedExternalOriginResolution(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "http://internal.service/update", nil)
	request.Header.Set("Origin", "https://admin.example.com")
	request.Header.Set("X-CSRF-Token", "token")
	request.AddCookie(&http.Cookie{Name: "sid", Value: "session"})
	config := CSRFConfig{
		SessionCookieName: "sid",
		ExternalOriginResolver: ExternalOriginResolverFunc(func(*http.Request) (string, error) {
			return "", errors.New("untrusted proxy")
		}),
		Verifier: CSRFTokenVerifierFunc(func(context.Context, string, string) error { return nil }),
	}
	called := false
	response := httptest.NewRecorder()
	CSRF(config)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })).ServeHTTP(response, request)
	if called || response.Code != http.StatusForbidden {
		t.Fatalf("called=%v status=%d", called, response.Code)
	}
}
