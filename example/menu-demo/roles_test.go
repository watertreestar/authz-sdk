package main

import (
	"context"
	"slices"
	"testing"
)

func TestWorkspaceRolesEnforceMenuAndBusinessPermissions(t *testing.T) {
	s, err := newWorkspace()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := s.settings(ctx, "bob"); err == nil {
		t.Fatal("non-admin read role settings")
	}
	if _, err := s.saveRole(ctx, "bob", "", workspaceRole{Name: "提权", Permissions: []string{"workspace:manage"}}); err == nil {
		t.Fatal("non-admin created role")
	}
	if _, err := s.saveRole(ctx, "alice", "admin", workspaceRole{Name: "管理员"}); err == nil {
		t.Fatal("builtin role modified")
	}
	if err := s.assignWorkspaceRole(ctx, "alice", "alice", "member"); err == nil {
		t.Fatal("last administrator removed")
	}
	role, err := s.saveRole(ctx, "alice", "", workspaceRole{Name: "文档访客", Permissions: []string{"document:edit"}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(role.Permissions, "document:read") {
		t.Fatal("dependency not normalized")
	}
	if err := s.assignWorkspaceRole(ctx, "alice", "bob", role.ID); err != nil {
		t.Fatal(err)
	}
	v, err := s.view(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if !v.CanDocuments || v.CanConfigure || v.CanMove || v.CanProjects {
		t.Fatalf("wrong menu flags: %+v", v)
	}
	if len(v.Documents) == 0 {
		t.Fatal("lost accessible documents")
	}
	if err := s.access(ctx, "bob", "brief", accessChange{}); err == nil {
		t.Fatal("role restriction bypassed")
	}
	// Even the document owner loses a function if their workspace role omits it.
	if err := s.assignWorkspaceRole(ctx, "alice", "carol", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := s.assignWorkspaceRole(ctx, "carol", "alice", role.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.move(ctx, "alice", "brief", "launch"); err == nil {
		t.Fatal("owner bypassed missing move function")
	}
	if err := s.access(ctx, "alice", "brief", accessChange{}); err == nil {
		t.Fatal("owner bypassed missing share function")
	}
	if _, err := s.settings(ctx, "alice"); err == nil {
		t.Fatal("stale administrator retained settings")
	}
	// Editing an assigned role changes the next projection, not only new assignees.
	role, err = s.saveRole(ctx, "carol", role.ID, workspaceRole{Name: "文档访客", Permissions: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	v, err = s.view(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if v.CanDocuments || len(v.Documents) > 0 {
		t.Fatal("role revocation not reflected")
	}
	// Granting function permissions does not expand resource access.
	role, err = s.saveRole(ctx, "carol", role.ID, workspaceRole{Name: "文档访客", Permissions: []string{"document:read", "document:move", "folder:add", "document:manage"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.move(ctx, "bob", "brief", "budget"); err == nil {
		t.Fatal("workspace function grant expanded resource scope")
	}
	if _, err := s.saveRole(ctx, "carol", "", workspaceRole{Name: "坏角色", Permissions: []string{"unknown"}}); err == nil {
		t.Fatal("unknown permission accepted")
	}
}
