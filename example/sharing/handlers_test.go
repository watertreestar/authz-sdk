package sharingexample

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/middleware/httpauth"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/sharing"
	"github.com/watertreestar/authz-sdk/ticket"
	"github.com/watertreestar/authz-sdk/transition"
)

// Test storage only: the example deliberately requires the host's real store.
type memory struct {
	mu          sync.Mutex
	publication *sharing.Publication
	grants      map[string]sharing.Grant
	approvals   map[string]sharing.Approval
	now         time.Time
}

func (s *memory) snapshot(q sharing.Query) (sharing.Snapshot, error) {
	v := sharing.Snapshot{}
	if q.CredentialID != "" {
		if g, ok := s.grants[q.CredentialID]; ok {
			v.Grant = &g
			q.PublicationID = g.PublicationID
		} else if s.publication != nil && s.publication.Link != nil && s.publication.Link.ID == q.CredentialID {
			q.PublicationID = s.publication.ID
		} else {
			return v, sharing.ErrCredential
		}
	}
	if s.publication != nil && s.publication.ID == q.PublicationID {
		v.Publication = s.publication
	}
	if a, ok := s.approvals[q.ApprovalID]; ok {
		v.Approval = &a
	}
	return v.Clone(), nil
}
func (s *memory) Load(_ context.Context, q sharing.Query) (sharing.Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshot(q)
}
func (s *memory) Commit(_ context.Context, p sharing.Plan) (transition.CommitReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := sharing.Query{Scope: p.Command.Scope, PublicationID: p.Command.PublicationID}
	if p.Before.Approval != nil {
		q.ApprovalID = p.Before.Approval.ID
	}
	v, err := s.snapshot(q)
	if err != nil {
		return transition.CommitReceipt{}, err
	}
	if err = p.Validate(v, s.now); err != nil {
		return transition.CommitReceipt{}, err
	}
	after := p.After.Clone()
	if after.Grant != nil {
		if _, exists := s.grants[after.Grant.Credential.ID]; exists {
			return transition.CommitReceipt{}, sharing.ErrConflict
		}
		s.grants[after.Grant.Credential.ID] = *after.Grant
	}
	s.publication = after.Publication
	if after.Approval != nil {
		s.approvals[after.Approval.ID] = *after.Approval
	}
	d, err := p.Digest()
	return transition.CommitReceipt{OperationID: p.OperationID, Digest: d, CommittedAt: s.now}, err
}

type hostFixture struct {
	handler   http.Handler
	service   *sharing.Service
	published sharing.Published
	actor     authn.SecurityContext
	caps      []sharing.Capability
}

func host(t *testing.T, mode sharing.Mode) hostFixture {
	t.Helper()
	s := &memory{grants: map[string]sharing.Grant{}, approvals: map[string]sharing.Approval{}, now: time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)}
	actor := authn.SecurityContext{Principal: authn.Principal{Type: authn.PrincipalUser, ID: "publisher", TenantID: "tenant-7"}}
	service, err := sharing.New(sharing.Config{
		Issuer: "issuer", AppID: "reports", Origin: "https://reports.example", Store: s,
		Clock: func() time.Time { return s.now },
		Authorizer: sharing.AuthorizerFunc(func(_ context.Context, actual authn.SecurityContext, c sharing.Command) (sharing.Approval, error) {
			if actual.Principal.ID != actor.Principal.ID {
				return sharing.Approval{}, sharing.ErrDenied
			}
			id, err := ticket.RandomID()
			if err != nil {
				return sharing.Approval{}, err
			}
			d, err := c.Digest()
			if err != nil {
				return sharing.Approval{}, err
			}
			a := sharing.Approval{ID: id, ActorID: actual.Principal.ID, CommandDigest: d, Version: 1, Enabled: true, ExpiresAt: s.now.Add(time.Minute)}
			s.mu.Lock()
			s.approvals[id] = a
			s.mu.Unlock()
			return a, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	caps := []sharing.Capability{}
	for _, id := range []string{"42", "43"} {
		caps = append(caps, sharing.Capability{Permission: "view.read", Resource: resource.Resource{TenantID: "tenant-7", AppID: "reports", Kind: "published-view", ID: id}, Operation: sharing.Read})
	}
	p, err := service.Publish(context.Background(), actor, sharing.Specification{Mode: mode, Capabilities: caps, ParentOrigins: []string{"https://portal.example"}})
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(Config{
		Service:   service,
		Bootstrap: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("public shell")) }),
		Resolve: func(r *http.Request) (resource.Resource, error) {
			for _, c := range caps {
				if c.Resource.ID == r.PathValue("id") {
					return c.Resource, nil
				}
			}
			return resource.Resource{}, sharing.ErrDenied
		},
		Read: func(ctx context.Context, target resource.Resource) (any, error) {
			if _, ok := httpauth.SecurityContextFromContext(ctx); ok {
				t.Fatal("visitor became a logged-in user")
			}
			if _, ok := sharing.FromContext(ctx); !ok {
				t.Fatal("missing publication authorization")
			}
			return map[string]string{"id": target.ID}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return hostFixture{h, service, p, actor, caps}
}
func (f hostFixture) request(method, path, body, key string, origins ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	for _, origin := range origins {
		r.Header.Add("Origin", origin)
	}
	if key != "" {
		r.Header.Set("Authorization", "Share "+key)
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}
func exchangeBody(t *testing.T, key string, caps []sharing.Capability) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"share_key": key, "capabilities": caps, "ttl_seconds": 60})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestLongShareToShortCredentialAndRevocationOverHTTP(t *testing.T) {
	f := host(t, sharing.Link)
	frame := f.request("GET", "/share/"+f.published.Publication.ID, "", "")
	if frame.Code != 200 || frame.Header().Get("Content-Security-Policy") != "frame-ancestors https://portal.example" || frame.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatal(frame)
	}
	response := f.request("POST", "/sharing/v1/exchanges", exchangeBody(t, f.published.Link.Value, f.caps[:1]), "", "https://reports.example")
	var grant struct {
		Type       string    `json:"credential_type"`
		Credential string    `json:"credential"`
		ExpiresAt  time.Time `json:"expires_at"`
	}
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &grant) != nil || grant.Type != "Share" || grant.Credential == "" || grant.ExpiresAt.IsZero() {
		t.Fatal(response)
	}
	for _, tc := range []struct {
		key, id string
		status  int
	}{
		{grant.Credential, "42", 200}, {grant.Credential, "43", 403},
		{f.published.Link.Value, "43", 200}, {"", "42", 401},
	} {
		w := f.request("GET", "/api/shared/views/"+tc.id, "", tc.key)
		if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" || len(w.Header().Values("Set-Cookie")) != 0 {
			t.Fatal(tc.id, tc.status, w)
		}
	}
	if w := f.request("POST", "/sharing/v1/exchanges", exchangeBody(t, grant.Credential, nil), "", "https://reports.example"); w.Code != 401 {
		t.Fatal("short credential renewed itself", w.Code)
	}
	if err := f.service.Revoke(context.Background(), f.actor, f.published.Publication.ID); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{f.published.Link.Value, grant.Credential} {
		if w := f.request("GET", "/api/shared/views/42", "", key); w.Code != 401 {
			t.Fatal("revocation", w.Code)
		}
	}
	if w := f.request("POST", "/sharing/v1/exchanges", exchangeBody(t, f.published.Link.Value, nil), "", "https://reports.example"); w.Code != 401 {
		t.Fatal("revoked key renewed", w.Code)
	}
}

func TestPublicPublicationNeedsNoCredential(t *testing.T) {
	f := host(t, sharing.Anonymous)
	path := "/api/public/" + f.published.Publication.ID + "/views/42"
	if w := f.request("GET", path, "", ""); w.Code != 200 {
		t.Fatal(w)
	}
	if err := f.service.Pause(context.Background(), f.actor, f.published.Publication.ID); err != nil {
		t.Fatal(err)
	}
	if w := f.request("GET", path, "", ""); w.Code != 403 {
		t.Fatal("paused anonymous publication", w.Code)
	}
}

func TestExchangeHTTPRejectsMalformedAndUntrustedInput(t *testing.T) {
	f := host(t, sharing.Link)
	valid := exchangeBody(t, f.published.Link.Value, f.caps[:1])
	for _, tc := range []struct {
		name, body string
		origins    []string
		status     int
	}{
		{"missing Origin", valid, nil, 403},
		{"parent Origin", valid, []string{"https://portal.example"}, 403},
		{"duplicate Origin", valid, []string{"https://reports.example", "https://reports.example"}, 403},
		{"claimed Origin in JSON", strings.TrimSuffix(valid, "}") + `,"origin":"https://reports.example"}`, []string{"https://reports.example"}, 400},
		{"unknown resource field", strings.Replace(valid, `"tenant_id":`, `"attributes":{},"tenant_id":`, 1), []string{"https://reports.example"}, 400},
		{"unknown capability field", strings.Replace(valid, `"operation":`, `"ignored":true,"operation":`, 1), []string{"https://reports.example"}, 400},
		{"trailing JSON", valid + " {}", []string{"https://reports.example"}, 400},
		{"negative TTL", strings.Replace(valid, `"ttl_seconds":60`, `"ttl_seconds":-1`, 1), []string{"https://reports.example"}, 400},
		{"oversized TTL", strings.Replace(valid, `"ttl_seconds":60`, `"ttl_seconds":3601`, 1), []string{"https://reports.example"}, 400},
		{"TTL outside publication", strings.Replace(valid, `"ttl_seconds":60`, `"ttl_seconds":301`, 1), []string{"https://reports.example"}, 403},
		{"widened capability", strings.Replace(valid, `"view.read"`, `"view.delete"`, 1), []string{"https://reports.example"}, 403},
		{"oversized body", `{"share_key":"` + strings.Repeat("x", 33<<10) + `"}`, []string{"https://reports.example"}, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := f.request("POST", "/sharing/v1/exchanges", tc.body, "", tc.origins...)
			if w.Code != tc.status {
				t.Fatal(tc.status, w.Code, w.Body.String())
			}
			if strings.Contains(w.Body.String(), f.published.Link.Value) {
				t.Fatal("credential leaked in response")
			}
		})
	}
}
