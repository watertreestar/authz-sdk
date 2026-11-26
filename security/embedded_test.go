package security_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/embedded"
	"github.com/watertreestar/authz-sdk/middleware/httpauth"
	"github.com/watertreestar/authz-sdk/oauthflow"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/security"
	"github.com/watertreestar/authz-sdk/security/policy"
	"github.com/watertreestar/authz-sdk/ticket"
	"github.com/watertreestar/authz-sdk/transition"
)

type embedStore struct {
	state embedded.Snapshot
	loads int
}

func (s *embedStore) Load(_ context.Context, q embedded.Query) (embedded.Snapshot, error) {
	s.loads++
	v := s.state.Clone()
	if q.GrantID == "" {
		v.Grant = nil
	}
	if q.GrantID == "" && q.LaunchID == "" {
		v.Launch = nil
	}
	return v, nil
}
func (s *embedStore) Commit(ctx context.Context, p embedded.Plan) (transition.CommitReceipt, error) {
	q := embedded.Query{}
	if p.Before.Launch != nil {
		q.LaunchID = p.Before.Launch.Code.ID
	}
	if p.Before.Grant != nil {
		q.GrantID = p.Before.Grant.Credential.ID
	}
	before, _ := s.Load(ctx, q)
	if err := p.Validate(before, now); err != nil {
		return transition.CommitReceipt{}, err
	}
	s.state = p.After.Clone()
	d, err := p.Digest()
	return transition.CommitReceipt{OperationID: p.OperationID, Digest: d, CommittedAt: now}, err
}
func embedFixture(t *testing.T) (*security.Runtime, *embedStore, ticket.Issued) {
	t.Helper()
	scope := ticket.Scope{Issuer: "issuer", TenantID: "tenant", AppID: "reports", ClientID: "partner"}
	caps := []embedded.Capability{{Permission: "report.read", Resource: resource.Resource{TenantID: "tenant", AppID: "reports", Kind: "report", ID: "42"}}}
	s := &embedStore{state: embedded.Snapshot{Application: embedded.Application{Scope: scope, Version: 1, Enabled: true, ExpiresAt: now.Add(time.Hour), Origin: "https://reports.example", Audience: "reports-api", ParentOrigins: []string{"https://partner.example"}, Allowed: caps, CodeTTL: time.Minute, GrantTTL: 5 * time.Minute, Client: oauthflow.ClientDefinition{ID: "partner", TenantID: "tenant", AppID: "reports", Version: 1, Type: oauthflow.ClientConfidential, Status: oauthflow.ClientActive, AuthenticationMethods: []oauthflow.ClientAuthenticationMethod{oauthflow.AuthMethodClientSecretBasic}, AllowedScopes: []string{"report.read"}, AllowedAudiences: []string{"reports-api"}}}}}
	service, err := embedded.New(embedded.Config{Issuer: "issuer", AppID: "reports", Origin: "https://reports.example", Store: s, Clock: func() time.Time { return now }, Clients: oauthflow.ClientAuthenticationVerifierFunc(func(_ context.Context, c oauthflow.ClientDefinition, in oauthflow.ClientAuthenticationInput) (oauthflow.ClientAuthenticationEvidence, error) {
		return oauthflow.ClientAuthenticationEvidence{ClientID: c.ID, Method: in.Method, VerificationID: "verified-in-test", VerifiedAt: now}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	h, err := embedded.NewHandshake()
	if err != nil {
		t.Fatal(err)
	}
	c, err := service.Issue(context.Background(), oauthflow.ClientAuthenticationInput{Method: oauthflow.AuthMethodClientSecretBasic}, embedded.IssueRequest{TenantID: "tenant", ClientID: "partner", ParentOrigin: "https://partner.example", FrameID: h.FrameID, CodeChallenge: h.Challenge, Capabilities: caps})
	if err != nil {
		t.Fatal(err)
	}
	g, err := service.Exchange(context.Background(), embedded.ExchangeRequest{Code: c.Value, Verifier: h.Verifier, FrameID: h.FrameID, ParentOrigin: "https://partner.example", Origin: "https://reports.example"})
	if err != nil {
		t.Fatal(err)
	}
	config := runtimeConfig()
	config.Embeddings = map[string]*embedded.Service{"reports": service}
	runtime, err := security.New(config)
	if err != nil {
		t.Fatal(err)
	}
	return runtime, s, g
}
func embedPolicy() policy.Policy {
	return security.Embedded("reports", "report.read").Resource(func(r *http.Request) (resource.Resource, error) {
		return resource.Resource{TenantID: "tenant", AppID: "reports", Kind: "report", ID: r.PathValue("id")}, nil
	})
}

func TestEmbeddedPolicyAcrossHTTPChiAndGin(t *testing.T) {
	for _, framework := range []string{"http", "chi", "gin"} {
		t.Run(framework, func(t *testing.T) {
			runtime, s, g := embedFixture(t)
			router := adapter(t, framework, runtime)
			calls := 0
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				a, ok := embedded.FromContext(r.Context())
				if !ok || a.GrantID != g.ID {
					t.Fatal("missing embedded authorization")
				}
				if _, ok = httpauth.SecurityContextFromContext(r.Context()); ok {
					t.Fatal("embedded access became user login")
				}
				target, ok := httpauth.AuthorizedResourceFromContext(r.Context())
				if !ok || target.ID != "42" {
					t.Fatal("resource missing")
				}
				w.WriteHeader(204)
			})
			if err := router.register("GET", "/embed/reports/{id}", embedPolicy(), handler); err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				path, authorization, origin string
				status                      int
			}{
				{"/embed/reports/42", "Embed " + g.Value, "", 204},
				{"/embed/reports/43", "Embed " + g.Value, "", 403},
				{"/embed/reports/42", "Bearer " + g.Value, "", 401},
				{"/embed/reports/42", "", "", 401},
				{"/embed/reports/42", "Embed " + g.Value, "https://evil.example", 403},
			} {
				q := httptest.NewRequest("GET", tc.path, nil)
				q.Header.Set("Authorization", tc.authorization)
				if tc.origin != "" {
					q.Header.Set("Origin", tc.origin)
				}
				q = q.WithContext(httpauth.WithSecurityContext(q.Context(), authn.SecurityContext{Principal: authn.Principal{ID: "inherited-user", Type: authn.PrincipalUser}}))
				w := httptest.NewRecorder()
				router.ServeHTTP(w, q)
				if w.Code != tc.status {
					t.Fatal(tc, w.Code)
				}
				if w.Header().Get("Cache-Control") != "no-store" {
					t.Fatal("cacheable authorization response")
				}
			}
			s.state.Application.Enabled = false
			q := httptest.NewRequest("GET", "/embed/reports/42", nil)
			q.Header.Set("Authorization", "Embed "+g.Value)
			w := httptest.NewRecorder()
			router.ServeHTTP(w, q)
			if w.Code != 401 || calls != 1 {
				t.Fatal("stale access reached handler", w.Code, calls)
			}
		})
	}
}
func TestOtherPoliciesClearEmbeddedAuthorization(t *testing.T) {
	runtime, _, g := embedFixture(t)
	for _, p := range []policy.Policy{security.Public(), security.Optional("user"), security.Require("user")} {
		inner, err := runtime.Compile(p)
		if err != nil {
			t.Fatal(err)
		}
		called := false
		next := inner(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
			if _, ok := embedded.FromContext(r.Context()); ok {
				t.Fatal("inherited grant")
			}
			w.WriteHeader(204)
		}))
		outer, err := runtime.Compile(embedPolicy())
		if err != nil {
			t.Fatal(err)
		}
		h := outer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			copy := r.Clone(r.Context())
			copy.Header.Del("Authorization")
			next.ServeHTTP(w, copy)
		}))
		q := httptest.NewRequest("GET", "/reports/42", nil)
		q.SetPathValue("id", "42")
		q.Header.Set("Authorization", "Embed "+g.Value)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, q)
		def, _ := p.Definition()
		if def.Mode == policy.RequiredMode {
			if called || w.Code != 401 {
				t.Fatal("grant bypassed normal login")
			}
		} else if !called || w.Code != 204 {
			t.Fatal(w.Code)
		}
	}
}
func TestEmbeddedPolicyRejectsMixedModesAtRegistration(t *testing.T) {
	runtime, _, _ := embedFixture(t)
	for _, p := range []policy.Policy{security.Embedded("missing", "report.read").Resource(func(*http.Request) (resource.Resource, error) { return resource.Resource{}, nil }), security.Embedded("reports", "report.read"), embedPolicy().Permissions(core.PermissionCheck("other")), embedPolicy().Safe("payment"), embedPolicy().StepUp(authn.StepUpRequirement{})} {
		if _, err := runtime.Compile(p); err == nil {
			t.Fatal("invalid mixed route accepted")
		}
	}
}
