package main

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestServiceInheritanceSharingAndMoveDependencies(t *testing.T) {
	ctx := context.Background()
	s, err := newWorkspace()
	if err != nil {
		t.Fatal(err)
	}
	allowed := func(user, code, kind, id string, want bool) {
		t.Helper()
		s.mu.Lock()
		defer s.mu.Unlock()
		got, err := s.allowed(ctx, user, code, kind, id)
		if err != nil || got != want {
			t.Fatalf("%s %s %s: %v %v, want %v", user, code, id, got, err, want)
		}
	}
	allowed("bob", "document:edit", "document", "brief", true)
	allowed("bob", "document:read", "document", "private", false)
	allowed("carol", "document:read", "document", "interview", true)
	allowed("carol", "document:edit", "document", "interview", false)
	allowed("alice", "document:edit", "document", "forecast", false)
	// Direct Go callers cannot bypass the application service's authorization.
	if err := s.member(ctx, "bob", "product", memberChange{"carol", "admin"}); err == nil {
		t.Fatal("editor managed project")
	}
	if err := s.member(ctx, "alice", "product", memberChange{"alice", "none"}); err == nil {
		t.Fatal("removed last administrator")
	}
	if err := s.access(ctx, "bob", "brief", accessChange{}); err == nil {
		t.Fatal("editor changed sharing")
	}
	if err := s.move(ctx, "alice", "brief", "budget"); err == nil {
		t.Fatal("source permission alone allowed move")
	}
	if s.findDoc("brief").Folder != "research" {
		t.Fatal("failed move mutated document")
	}
	if err := s.move(ctx, "bob", "brief", "launch"); err == nil {
		t.Fatal("editor changed inherited audience without manage")
	}
	// Independent document removes the inheritance edge, not direct shares/owner.
	if err := s.access(ctx, "alice", "brief", accessChange{Independent: true, Shares: map[string]string{"bob": "editor"}}); err != nil {
		t.Fatal(err)
	}
	allowed("bob", "document:edit", "document", "brief", true)
	allowed("bob", "document:read", "document", "brief", true)
	if err := s.access(ctx, "alice", "brief", accessChange{Independent: true}); err != nil {
		t.Fatal(err)
	}
	allowed("bob", "document:read", "document", "brief", false)
	allowed("alice", "document:manage", "document", "brief", true)
	// Restore inheritance; project membership revocation propagates immediately.
	if err := s.access(ctx, "alice", "brief", accessChange{}); err != nil {
		t.Fatal(err)
	}
	if err := s.member(ctx, "alice", "product", memberChange{"bob", "none"}); err != nil {
		t.Fatal(err)
	}
	allowed("bob", "document:read", "document", "brief", false)
	if err := s.member(ctx, "alice", "product", memberChange{"bob", "editor"}); err != nil {
		t.Fatal(err)
	}
	// A destination grant makes a previously denied operation possible.
	if err := s.member(ctx, "carol", "finance", memberChange{"alice", "editor"}); err != nil {
		t.Fatal(err)
	}
	if err := s.move(ctx, "alice", "brief", "budget"); err != nil {
		t.Fatal(err)
	}
	if s.findDoc("brief").Folder != "budget" {
		t.Fatal("move not persisted")
	}
	allowed("bob", "document:read", "document", "brief", false)
	allowed("carol", "document:edit", "document", "brief", true)
	allowed("alice", "document:manage", "document", "brief", true)
	// Direct shares survive project membership removal.
	if err := s.access(ctx, "alice", "interview", accessChange{Shares: map[string]string{"bob": "viewer", "carol": "viewer"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.member(ctx, "alice", "product", memberChange{"bob", "none"}); err != nil {
		t.Fatal(err)
	}
	allowed("bob", "document:read", "document", "interview", true)
	if err := s.access(ctx, "alice", "interview", accessChange{Shares: map[string]string{"unknown": "editor"}}); err == nil {
		t.Fatal("invalid share accepted")
	}
	// Public UI projection does not expose inaccessible documents, memberships,
	// global activity or names of inaccessible destinations.
	v, err := s.view(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Documents) != 1 || v.Documents[0].ID != "interview" {
		t.Fatalf("unexpected documents: %+v", v.Documents)
	}
	for _, p := range v.Projects {
		if len(p.Members) > 0 {
			t.Fatal("non-manager saw membership details")
		}
	}
	if len(v.Activity) > 0 {
		t.Fatal("private activity leaked")
	}
	for _, d := range v.Documents {
		if len(d.Shares) > 0 {
			t.Fatal("share details leaked")
		}
		if len(d.Moves) > 0 {
			t.Fatal("inaccessible destinations leaked")
		}
	}
}

func TestHTTPAuthenticationAndFreshAuthorization(t *testing.T) {
	s, err := newWorkspace()
	if err != nil {
		t.Fatal(err)
	}
	h := handler(s)
	request := func(method, path, user, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if user != "" {
			r.SetBasicAuth(user, user+"-demo")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := request("GET", "/api/settings", "bob", ""); w.Code != 403 {
		t.Fatal("non-admin settings API")
	}
	if w := request("GET", "/api/settings", "alice", ""); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	created := request("POST", "/api/settings/roles", "alice", `{"name":"只读访客","permissions":["document:read"]}`)
	if created.Code != 200 {
		t.Fatal(created.Body.String())
	}
	var createdRole workspaceRole
	if err := json.Unmarshal(created.Body.Bytes(), &createdRole); err != nil {
		t.Fatal(err)
	}
	if w := request("PUT", "/api/settings/assignments", "bob", `{"user":"bob","role":"admin"}`); w.Code != 403 {
		t.Fatal("assignment escalation")
	}
	if w := request("GET", "/api/workspace", "", ""); w.Code != 401 {
		t.Fatal("anonymous user accepted")
	}
	if w := request("GET", "/api/workspace", "alice", ""); w.Code != 200 {
		t.Fatalf("view %d %s", w.Code, w.Body.String())
	} else {
		var v workspaceView
		if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		if len(v.Documents) != 5 {
			t.Fatalf("alice document count %d", len(v.Documents))
		}
	}
	if w := request("POST", "/api/documents/brief/move", "alice", `{"folder":"budget"}`); w.Code != 403 {
		t.Fatalf("move %d %s", w.Code, w.Body.String())
	}
	if w := request("PUT", "/api/projects/finance/members", "carol", `{"user":"alice","role":"editor"}`); w.Code != 200 {
		t.Fatalf("grant %d %s", w.Code, w.Body.String())
	}
	if w := request("POST", "/api/documents/brief/move", "alice", `{"folder":"budget"}`); w.Code != 200 {
		t.Fatalf("move %d %s", w.Code, w.Body.String())
	}
	if w := request("PUT", "/api/projects/finance/members", "carol", `{"user":"alice","role":"viewer"}`); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	// A previously allowed button/preview cannot authorize a later write.
	if w := request("POST", "/api/documents/checklist/move", "alice", `{"folder":"budget"}`); w.Code != 403 {
		t.Fatal("stale privilege reused")
	}
	for _, body := range []string{`{"folder":"budget","owner":"alice"}`, `{"folder":"budget"} {}`, `{"folder":"unknown"}`} {
		if w := request("POST", "/api/documents/brief/move", "alice", body); w.Code != 400 {
			t.Fatalf("invalid input %d %s", w.Code, w.Body.String())
		}
	}
	if w := request("PUT", "/api/documents/brief/access", "bob", `{"independent":false,"shares":{"bob":"editor"}}`); w.Code != 403 {
		t.Fatal("direct API escalated share")
	}
}
