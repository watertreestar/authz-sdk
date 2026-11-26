package security_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/middleware/httpauth"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/security"
	"github.com/watertreestar/authz-sdk/security/policy"
	"github.com/watertreestar/authz-sdk/sharing"
	"github.com/watertreestar/authz-sdk/ticket"
	"github.com/watertreestar/authz-sdk/transition"
)

type shareStore struct{ state sharing.Snapshot }

func (s *shareStore) Load(_ context.Context, q sharing.Query) (sharing.Snapshot, error) {
	v := s.state.Clone()
	if q.ApprovalID == "" {
		v.Approval = nil
	}
	return v, nil
}
func (s *shareStore) Commit(ctx context.Context, p sharing.Plan) (transition.CommitReceipt, error) {
	q := sharing.Query{PublicationID: p.Command.PublicationID}
	if p.Before.Approval != nil {
		q.ApprovalID = p.Before.Approval.ID
	}
	current, _ := s.Load(ctx, q)
	if err := p.Validate(current, now); err != nil {
		return transition.CommitReceipt{}, err
	}
	s.state = p.After.Clone()
	d, err := p.Digest()
	return transition.CommitReceipt{OperationID: p.OperationID, Digest: d, CommittedAt: now}, err
}
func shareFixture(t *testing.T, mode sharing.Mode, writable bool) (*security.Runtime, *shareStore, sharing.Published) {
	t.Helper()
	store := &shareStore{}
	service, err := sharing.New(sharing.Config{Issuer: "issuer", AppID: "reports", Origin: "https://reports.example", Store: store, Clock: func() time.Time { return now }, Authorizer: sharing.AuthorizerFunc(func(_ context.Context, s authn.SecurityContext, c sharing.Command) (sharing.Approval, error) {
		id, _ := ticket.RandomID()
		d, err := c.Digest()
		a := sharing.Approval{ID: id, ActorID: s.Principal.ID, CommandDigest: d, Version: 1, Enabled: true, ExpiresAt: now.Add(time.Minute)}
		store.state.Approval = &a
		return a, err
	})})
	if err != nil {
		t.Fatal(err)
	}
	spec := sharing.Specification{Mode: mode, Capabilities: []sharing.Capability{{Permission: "report.read", Resource: resource.Resource{TenantID: "tenant", AppID: "reports", Kind: "published-report", ID: "42"}, Operation: sharing.Read}}}
	if writable {
		spec.Access = sharing.ReadWrite
		spec.Capabilities = append(spec.Capabilities, sharing.Capability{Permission: "report.comment", Resource: spec.Capabilities[0].Resource, Operation: sharing.Write})
	}
	p, err := service.Publish(context.Background(), authn.SecurityContext{Principal: authn.Principal{Type: authn.PrincipalUser, ID: "publisher", TenantID: "tenant"}}, spec)
	if err != nil {
		t.Fatal(err)
	}
	config := runtimeConfig()
	config.Shares = map[string]*sharing.Service{"reports": service}
	runtime, err := security.New(config)
	if err != nil {
		t.Fatal(err)
	}
	return runtime, store, p
}
func shareTarget(r *http.Request) (resource.Resource, error) {
	return resource.Resource{TenantID: "tenant", AppID: "reports", Kind: "published-report", ID: r.PathValue("id")}, nil
}
func TestAnonymousAndSharedAcrossThreeRouters(t *testing.T) {
	for _, framework := range []string{"http", "chi", "gin"} {
		for _, mode := range []sharing.Mode{sharing.Anonymous, sharing.Link} {
			t.Run(framework+"/"+string(mode), func(t *testing.T) {
				runtime, store, p := shareFixture(t, mode, false)
				router := adapter(t, framework, runtime)
				declaration := security.Shared("reports", "report.read").Resource(shareTarget)
				if mode == sharing.Anonymous {
					declaration = security.Anonymous("reports", "report.read").Publication(func(*http.Request) (string, error) { return p.Publication.ID, nil }).Resource(shareTarget)
				}
				calls := 0
				handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls++
					a, ok := sharing.FromContext(r.Context())
					if !ok || a.PublicationID != p.Publication.ID || a.Access != sharing.ReadOnly {
						t.Fatal("missing visitor authorization")
					}
					if _, ok = httpauth.SecurityContextFromContext(r.Context()); ok {
						t.Fatal("visitor became user")
					}
					target, ok := httpauth.AuthorizedResourceFromContext(r.Context())
					if !ok || target.ID != "42" {
						t.Fatal("missing checked target")
					}
					w.WriteHeader(204)
				})
				if err := router.register("GET", "/views/{id}", declaration, handler); err != nil {
					t.Fatal(err)
				}
				if err := router.register("POST", "/views/{id}", declaration, handler); err != nil {
					t.Fatal(err)
				}
				request := func(method, id, token string) int {
					q := httptest.NewRequest(method, "/views/"+id, nil)
					if token != "" {
						q.Header.Set("Authorization", token)
					}
					q = q.WithContext(httpauth.WithSecurityContext(q.Context(), authn.SecurityContext{Principal: authn.Principal{Type: authn.PrincipalUser, ID: "inherited"}}))
					w := httptest.NewRecorder()
					router.ServeHTTP(w, q)
					return w.Code
				}
				header := "Share " + p.Link.Value
				if mode == sharing.Anonymous {
					header = "Bearer expired-user-token"
				}
				if status := request("GET", "42", header); status != 204 {
					t.Fatal(status)
				}
				if status := request("GET", "43", header); status != 403 {
					t.Fatal("cross-resource", status)
				}
				if status := request("POST", "42", header); status != 403 {
					t.Fatal("read-only route wrote", status)
				}
				if mode == sharing.Link {
					for _, h := range []string{"", "Bearer " + p.Link.Value, "Embed " + p.Link.Value, "Share invalid"} {
						if status := request("GET", "42", h); status != 401 {
							t.Fatal("wrong credential", h, status)
						}
					}
				}
				store.state.Publication.Status = sharing.Paused
				status := request("GET", "42", header)
				if status == 204 || calls != 1 {
					t.Fatal("paused publication allowed", status, calls)
				}
			})
		}
	}
}
func TestAnonymousWritesAreExplicitAndSameOrigin(t *testing.T) {
	runtime, _, p := shareFixture(t, sharing.Anonymous, true)
	declaration := security.Anonymous("reports", "report.comment").Write().Publication(func(*http.Request) (string, error) { return p.Publication.ID, nil }).Resource(shareTarget)
	wrap, err := runtime.Compile(declaration)
	if err != nil {
		t.Fatal(err)
	}
	h := wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	for _, tc := range []struct {
		method, origin string
		status         int
	}{{"GET", "https://reports.example", 403}, {"POST", "", 403}, {"POST", "https://evil.example", 403}, {"POST", "https://reports.example", 204}} {
		q := httptest.NewRequest(tc.method, "/views/42", nil)
		q.SetPathValue("id", "42")
		if tc.origin != "" {
			q.Header.Set("Origin", tc.origin)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, q)
		if w.Code != tc.status {
			t.Fatal(tc, w.Code)
		}
	}
}
func TestVisitorContextDoesNotBypassOrdinaryPolicies(t *testing.T) {
	runtime, _, p := shareFixture(t, sharing.Link, false)
	for _, innerPolicy := range []policy.Policy{security.Public(), security.Optional("user"), security.Require("user")} {
		wrap, err := runtime.Compile(innerPolicy)
		if err != nil {
			t.Fatal(err)
		}
		called := false
		inner := wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
			if _, ok := sharing.FromContext(r.Context()); ok {
				t.Fatal("inherited share context")
			}
			w.WriteHeader(204)
		}))
		outerWrap, err := runtime.Compile(security.Shared("reports", "report.read").Resource(shareTarget))
		if err != nil {
			t.Fatal(err)
		}
		h := outerWrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			copy := r.Clone(r.Context())
			copy.Header.Del("Authorization")
			inner.ServeHTTP(w, copy)
		}))
		q := httptest.NewRequest("GET", "/views/42", nil)
		q.SetPathValue("id", "42")
		q.Header.Set("Authorization", "Share "+p.Link.Value)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, q)
		d, _ := innerPolicy.Definition()
		if d.Mode == policy.RequiredMode {
			if called || w.Code != 401 {
				t.Fatal("visitor became login")
			}
		} else if !called || w.Code != 204 {
			t.Fatal(w.Code)
		}
	}
}
func TestVisitorDeclarationsRejectMixedAndUnboundPolicies(t *testing.T) {
	runtime, _, _ := shareFixture(t, sharing.Link, false)
	pub := func(*http.Request) (string, error) { return "id", nil }
	for _, p := range []policy.Policy{security.Anonymous("reports", "report.read").Resource(shareTarget), security.Shared("missing", "report.read").Resource(shareTarget), security.Shared("reports", "report.read").Publication(pub).Resource(shareTarget), security.Public().Write(), security.Shared("reports", "report.read").Resource(shareTarget).Safe("pay"), security.Require("user").Publication(pub)} {
		if _, err := runtime.Compile(p); err == nil {
			t.Fatal("invalid policy accepted")
		}
	}
}
