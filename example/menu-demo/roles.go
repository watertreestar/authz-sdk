package main

import (
	"context"
	"fmt"
	"slices"
	"strings"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/resource"
)

type workspaceRole struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Permissions []string `json:"permissions"`
	Builtin     bool     `json:"builtin"`
}
type permissionChoice struct {
	Code     string   `json:"code"`
	Name     string   `json:"name"`
	Requires []string `json:"requires"`
}
type permissionGroup struct {
	Name        string             `json:"name"`
	Permissions []permissionChoice `json:"permissions"`
}

var roleCatalog = []permissionGroup{
	{"团队文档", []permissionChoice{
		{"document:read", "进入文档页面与查看文档", nil},
		{"document:edit", "编辑文档", []string{"document:read"}},
		{"document:move", "移动文档", []string{"document:read", "folder:read"}},
		{"document:manage", "管理文档分享", []string{"document:read"}},
		{"folder:read", "浏览文件夹", nil},
		{"folder:add", "向文件夹添加内容", []string{"folder:read"}},
	}},
	{"项目空间", []permissionChoice{
		{"project:read", "进入项目空间", nil},
		{"project:manage", "管理项目成员", []string{"project:read"}},
	}},
	{"工作区设置", []permissionChoice{{"workspace:manage", "管理角色与成员分配", nil}}},
}

type settingsView struct {
	Roles       []workspaceRole   `json:"roles"`
	Assignments map[string]string `json:"assignments"`
	Catalog     []permissionGroup `json:"catalog"`
	People      []person          `json:"people"`
}

// Called under mu. Workspace configuration is itself authorized through SDK
// RBAC, without an unrelated project/document relationship requirement.
func (s *workspace) feature(ctx context.Context, u, code string) (bool, error) {
	if !knownUser(u) {
		return false, nil
	}
	p, err := core.NewAuthorizationPipeline(s.base, s.registry)
	if err != nil {
		return false, err
	}
	d, err := p.AuthorizeSecurity(ctx, authn.SecurityContext{Principal: authn.Principal{Type: authn.PrincipalUser, ID: u, TenantID: tenantID}, Credential: authn.CredentialContext{ScopeUnrestricted: true, AudienceUnrestricted: true}}, code, resource.Resource{Kind: "workspace", ID: tenantID, TenantID: tenantID})
	return d.Allowed(), err
}
func (s *workspace) requireSettings(ctx context.Context, u string) error {
	ok, err := s.feature(ctx, u, "workspace:manage")
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("只有具有工作区设置权限的成员可以管理角色")
	}
	return nil
}
func (s *workspace) settings(ctx context.Context, u string) (settingsView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireSettings(ctx, u); err != nil {
		return settingsView{}, err
	}
	v := settingsView{Roles: []workspaceRole{}, Assignments: map[string]string{}, Catalog: roleCatalog, People: people}
	for _, r := range s.roles {
		r.Permissions = slices.Clone(r.Permissions)
		v.Roles = append(v.Roles, r)
	}
	for k, r := range s.assignments {
		v.Assignments[k] = r
	}
	return v, nil
}
func (s *workspace) saveRole(ctx context.Context, u, id string, b workspaceRole) (workspaceRole, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireSettings(ctx, u); err != nil {
		return workspaceRole{}, err
	}
	name := strings.TrimSpace(b.Name)
	if name == "" || len([]rune(name)) > 30 {
		return workspaceRole{}, invalid("请输入 1—30 字的角色名称")
	}
	index := -1
	for i, r := range s.roles {
		if r.ID == id {
			index = i
		}
		if r.Name == name && r.ID != id {
			return workspaceRole{}, invalid("角色名称已存在")
		}
	}
	if id != "" && index < 0 {
		return workspaceRole{}, invalid("角色不存在")
	}
	if index >= 0 && s.roles[index].Builtin {
		return workspaceRole{}, invalid("内置管理员角色不可修改，请创建自定义角色")
	}
	codes := slices.Clone(b.Permissions)
	for _, code := range codes {
		if _, ok := s.registry.Permission(code); !ok {
			return workspaceRole{}, invalid("选择了未知功能")
		}
	}
	// Expand UI/business dependencies server-side too, never trust checkbox logic.
	for changed := true; changed; {
		changed = false
		for _, group := range roleCatalog {
			for _, choice := range group.Permissions {
				if slices.Contains(codes, choice.Code) {
					for _, dependency := range choice.Requires {
						if !slices.Contains(codes, dependency) {
							codes = append(codes, dependency)
							changed = true
						}
					}
				}
			}
		}
	}
	slices.Sort(codes)
	codes = slices.Compact(codes)
	if id == "" {
		s.roleSequence++
		id = fmt.Sprintf("custom-%d", s.roleSequence)
	}
	role := workspaceRole{ID: id, Name: name, Permissions: codes}
	if index < 0 {
		s.roles = append(s.roles, role)
	} else {
		s.roles[index] = role
	}
	return role, nil
}
func (s *workspace) assignWorkspaceRole(ctx context.Context, u, user, role string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireSettings(ctx, u); err != nil {
		return err
	}
	if !knownUser(user) || !slices.ContainsFunc(s.roles, func(r workspaceRole) bool { return r.ID == role }) {
		return invalid("请选择有效的成员和角色")
	}
	// The immutable admin role and at least one assignee guarantee recovery.
	if s.assignments[user] == "admin" && role != "admin" {
		others := 0
		for id, r := range s.assignments {
			if id != user && r == "admin" {
				others++
			}
		}
		if others == 0 {
			return invalid("请至少保留一位工作区管理员")
		}
	}
	s.assignments[user] = role
	return nil
}
