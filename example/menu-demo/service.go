package main

import (
	"context"
	"fmt"
	"slices"
	"sync"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/relationship"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/tenant"
)

const tenantID = "acme"

type inputError struct{ message string }

func (e *inputError) Error() string { return e.message }
func invalid(s string) error        { return &inputError{s} }

type person struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Title string `json:"title"`
}

var people = []person{{"alice", "林悦", "产品负责人"}, {"bob", "陈舟", "设计师"}, {"carol", "许宁", "财务顾问"}}

func knownUser(id string) bool {
	return slices.ContainsFunc(people, func(p person) bool { return p.ID == id })
}

type project struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Members     map[string]string `json:"members"`
}
type folder struct {
	ID      string `json:"id"`
	Project string `json:"project"`
	Name    string `json:"name"`
}
type document struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Folder      string            `json:"folder"`
	Independent bool              `json:"independent"`
	Shares      map[string]string `json:"shares"`
	Owner       string            `json:"owner"`
	Summary     string            `json:"summary"`
}
type accessChange struct {
	Independent bool              `json:"independent"`
	Shares      map[string]string `json:"shares"`
}
type memberChange struct {
	User string `json:"user"`
	Role string `json:"role"`
}
type workspace struct {
	mu           sync.Mutex
	registry     *core.Registry
	base         core.Authorizer
	schema       relationship.Schema
	projects     []project
	folders      []folder
	documents    []document
	activity     []string
	roles        []workspaceRole
	assignments  map[string]string
	roleSequence int
}

func relation(name string) relationship.Rewrite {
	return relationship.Rewrite{Kind: relationship.RewriteRelation, Relation: name}
}
func inherited(name string) relationship.Rewrite {
	return relationship.Rewrite{Kind: relationship.RewriteTupleToUserset, TuplesetRelation: "parent", ComputedRelation: name}
}
func union(children ...relationship.Rewrite) relationship.Rewrite {
	if len(children) == 1 {
		return children[0]
	}
	return relationship.Rewrite{Kind: relationship.RewriteUnion, Children: children}
}
func schema() relationship.Schema {
	types := []relationship.ObjectTypeDefinition{{Name: "user"}}
	for _, kind := range []string{"project", "folder", "document"} {
		relations := []relationship.RelationDefinition{}
		for _, r := range []string{"viewer", "editor", "admin"} {
			relations = append(relations, relationship.RelationDefinition{Name: r, AllowedSubjects: []relationship.SubjectType{{Type: "user"}}})
		}
		view := []relationship.Rewrite{relation("viewer"), relation("editor"), relation("admin")}
		edit := []relationship.Rewrite{relation("editor"), relation("admin")}
		manage := []relationship.Rewrite{relation("admin")}
		if kind != "project" {
			parent := "project"
			if kind == "document" {
				parent = "folder"
			}
			relations = append(relations, relationship.RelationDefinition{Name: "parent", AllowedSubjects: []relationship.SubjectType{{Type: parent}}})
			view = append(view, inherited("view"))
			edit = append(edit, inherited("edit"))
			manage = append(manage, inherited("manage"))
		}
		types = append(types, relationship.ObjectTypeDefinition{Name: kind, Relations: relations, Permissions: []relationship.PermissionDefinition{{Name: "view", Rewrite: union(view...)}, {Name: "edit", Rewrite: union(edit...)}, {Name: "manage", Rewrite: union(manage...)}}})
	}
	return relationship.Schema{TenantID: tenantID, ObjectTypes: types}
}
func newWorkspace() (*workspace, error) {
	reg := core.NewRegistry()
	if err := reg.RegisterCapability(core.Capability{Code: "collaboration", Name: "团队协作"}); err != nil {
		return nil, err
	}
	codes := []string{"document:read", "document:edit", "document:move", "document:manage", "folder:read", "folder:add", "project:read", "project:manage", "workspace:manage"}
	for _, c := range codes {
		p := core.Permission{Code: c, Name: c, Capability: "collaboration"}
		if c == "document:edit" {
			p.DependsOn = []string{"document:read"}
		}
		if err := reg.RegisterPermission(p); err != nil {
			return nil, err
		}
	}
	// The role configuration is the live RBAC ceiling. ReBAC subsequently
	// intersects these feature grants with concrete resource relationships.
	state := tenant.State{Tenants: []tenant.Tenant{{ID: tenantID, Name: "拾光设计", Status: tenant.StatusActive}}}
	ev, err := tenant.NewEvaluator(reg)
	if err != nil {
		return nil, err
	}
	var current *workspace
	base, err := tenant.NewAuthorizer(ev, tenant.StateProviderFunc(func(context.Context, string) (tenant.State, error) {
		next := state.Clone()
		next.Roles = nil
		next.Assignments = nil
		for _, role := range current.roles {
			policies := []tenant.Policy{}
			for _, code := range role.Permissions {
				policies = append(policies, tenant.Policy{Permission: code, Effect: tenant.EffectAllow})
			}
			next.Roles = append(next.Roles, tenant.Role{ID: role.ID, TenantID: tenantID, Name: role.Name, Policies: policies})
		}
		for user, role := range current.assignments {
			next.Assignments = append(next.Assignments, tenant.RoleAssignment{TenantID: tenantID, SubjectType: "user", SubjectID: user, RoleID: role})
		}
		return next, nil
	}))
	if err != nil {
		return nil, err
	}
	s := &workspace{registry: reg, base: base, schema: schema(), projects: []project{
		{"product", "春日新品计划", "从灵感到发布，和团队一起把好想法变成现实。", map[string]string{"alice": "admin", "bob": "editor"}},
		{"finance", "经营与预算", "预算、合同与经营资料，按需与团队分享。", map[string]string{"alice": "viewer", "carol": "admin"}},
	}, folders: []folder{{"research", "product", "01 · 产品研究"}, {"launch", "product", "02 · 发布准备"}, {"budget", "finance", "预算与合同"}}, documents: []document{
		{"brief", "新品企划书", "research", false, map[string]string{}, "alice", "关于下一季新品的方向、用户洞察与产品定位。"},
		{"interview", "用户访谈笔记", "research", false, map[string]string{"carol": "viewer"}, "alice", "汇总十二位用户的真实反馈与关键发现。"},
		{"private", "未公开的设计草案", "research", true, map[string]string{}, "alice", "尚未定稿的创意，仅邀请指定伙伴协作。"},
		{"checklist", "上线检查清单", "launch", false, map[string]string{}, "alice", "发布前需要确认的内容、设计与渠道事项。"},
		{"forecast", "季度预算", "budget", false, map[string]string{}, "carol", "本季度的成本规划与预算分配。"},
	}, activity: []string{"工作区已准备就绪，邀请你的团队开始协作。"}}
	current = s
	memberCodes := slices.DeleteFunc(slices.Clone(codes), func(code string) bool { return code == "workspace:manage" })
	s.roles = []workspaceRole{{ID: "admin", Name: "工作区管理员", Permissions: slices.Clone(codes), Builtin: true}, {ID: "member", Name: "团队成员", Permissions: memberCodes}}
	s.assignments = map[string]string{"alice": "admin", "bob": "member", "carol": "member"}
	if err := s.schema.Validate(); err != nil {
		return nil, err
	}
	return s, nil
}
func (s *workspace) findDoc(id string) *document {
	for i := range s.documents {
		if s.documents[i].ID == id {
			return &s.documents[i]
		}
	}
	return nil
}
func (s *workspace) findFolder(id string) *folder {
	for i := range s.folders {
		if s.folders[i].ID == id {
			return &s.folders[i]
		}
	}
	return nil
}
func (s *workspace) findProject(id string) *project {
	for i := range s.projects {
		if s.projects[i].ID == id {
			return &s.projects[i]
		}
	}
	return nil
}

// All callers hold mu: authorization and mutation use the same consistent
// snapshot, preventing a role/parent change between checking and committing.
func (s *workspace) pipeline() (*core.AuthorizationPipeline, error) {
	tuples := []relationship.Tuple{}
	add := func(kind, id, rel, subjectType, subjectID string) {
		tuples = append(tuples, relationship.Tuple{TenantID: tenantID, Resource: relationship.Object{Type: kind, ID: id}, Relation: rel, Subject: relationship.Subject{Type: subjectType, ID: subjectID}})
	}
	for _, p := range s.projects {
		for u, r := range p.Members {
			add("project", p.ID, r, "user", u)
		}
	}
	for _, f := range s.folders {
		add("folder", f.ID, "parent", "project", f.Project)
	}
	for _, d := range s.documents {
		add("document", d.ID, "admin", "user", d.Owner)
		if !d.Independent {
			add("document", d.ID, "parent", "folder", d.Folder)
		}
		for u, r := range d.Shares {
			add("document", d.ID, r, "user", u)
		}
	}
	snap := relationship.Snapshot{Schema: &s.schema, Tuples: tuples, DefaultMaxDepth: 16}
	mapping := map[string]string{"document:read": "view", "document:edit": "edit", "document:move": "edit", "document:manage": "manage", "folder:read": "view", "folder:add": "edit", "project:read": "view", "project:manage": "manage"}
	return core.NewAuthorizationPipeline(s.base, s.registry, core.WithRelationshipChecker(snap, func(p authn.Principal, code string, r resource.Resource) (relationship.CheckRequest, error) {
		rel, ok := mapping[code]
		if !ok {
			return relationship.CheckRequest{}, fmt.Errorf("未定义的操作")
		}
		return relationship.CheckRequest{TenantID: r.TenantID, Subject: relationship.Subject{Type: string(p.Type), ID: p.ID}, Resource: relationship.Object{Type: r.Kind, ID: r.ID}, Relation: rel}, nil
	}))
}
func (s *workspace) allowed(ctx context.Context, u, code, kind, id string) (bool, error) {
	if !knownUser(u) {
		return false, nil
	}
	p, err := s.pipeline()
	if err != nil {
		return false, err
	}
	security := authn.SecurityContext{Principal: authn.Principal{Type: authn.PrincipalUser, ID: u, TenantID: tenantID}, Credential: authn.CredentialContext{ScopeUnrestricted: true, AudienceUnrestricted: true}}
	d, err := p.AuthorizeSecurity(ctx, security, code, resource.Resource{Kind: kind, ID: id, TenantID: tenantID})
	return d.Allowed(), err
}

type requirement struct {
	Label   string `json:"label"`
	Allowed bool   `json:"allowed"`
}
type moveOption struct {
	Folder  string        `json:"folder"`
	Name    string        `json:"name"`
	Allowed bool          `json:"allowed"`
	Checks  []requirement `json:"checks"`
}

// The exact same evaluator powers UI availability and the committed use case.
func (s *workspace) evaluateMove(ctx context.Context, u string, d *document, f *folder) (moveOption, error) {
	option := moveOption{Folder: f.ID, Name: s.findProject(f.Project).Name + " / " + f.Name, Allowed: true, Checks: []requirement{}}
	for _, r := range []struct{ label, code, kind, id string }{{"可以移动这份文档", "document:move", "document", d.ID}, {"可以向目标文件夹添加内容", "folder:add", "folder", f.ID}} {
		ok, err := s.allowed(ctx, u, r.code, r.kind, r.id)
		if err != nil {
			return option, err
		}
		option.Checks = append(option.Checks, requirement{r.label, ok})
		option.Allowed = option.Allowed && ok
	}
	// Moving changes who inherits access. Require control of sharing, not just edit.
	manage, err := s.allowed(ctx, u, "document:manage", "document", d.ID)
	if err != nil {
		return option, err
	}
	option.Checks = append(option.Checks, requirement{"可以调整文档的访问范围", manage})
	option.Allowed = option.Allowed && manage
	different := d.Folder != f.ID
	option.Checks = append(option.Checks, requirement{"目标与当前位置不同", different})
	option.Allowed = option.Allowed && different
	return option, nil
}
func (s *workspace) move(ctx context.Context, u, id, destination string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, f := s.findDoc(id), s.findFolder(destination)
	if d == nil || f == nil {
		return invalid("文档或文件夹不存在")
	}
	option, err := s.evaluateMove(ctx, u, d, f)
	if err != nil {
		return err
	}
	for _, c := range option.Checks {
		if !c.Allowed {
			return fmt.Errorf("暂时无法移动：%s未满足", c.Label)
		}
	}
	d.Folder = f.ID
	s.record(u, "移动了「"+d.Name+"」到 "+option.Name)
	return nil
}
func (s *workspace) access(ctx context.Context, u, id string, b accessChange) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.findDoc(id)
	if d == nil {
		return invalid("文档不存在")
	}
	ok, err := s.allowed(ctx, u, "document:manage", "document", id)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("只有文档负责人或有管理权限的项目成员可以更改访问设置")
	}
	for user, role := range b.Shares {
		if !knownUser(user) || !slices.Contains([]string{"viewer", "editor"}, role) || user == d.Owner {
			return invalid("请选择有效的成员与访问身份；负责人始终保留管理权限")
		}
	}
	// Deep-copy the request; a caller cannot mutate stored access after return.
	shares := map[string]string{}
	for user, role := range b.Shares {
		shares[user] = role
	}
	d.Independent = b.Independent
	d.Shares = shares
	s.record(u, "更新了「"+d.Name+"」的访问权限")
	return nil
}
func (s *workspace) member(ctx context.Context, u, id string, b memberChange) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.findProject(id)
	if p == nil {
		return invalid("项目不存在")
	}
	ok, err := s.allowed(ctx, u, "project:manage", "project", id)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("只有项目管理员可以管理成员")
	}
	if !knownUser(b.User) || !slices.Contains([]string{"admin", "editor", "viewer", "none"}, b.Role) {
		return invalid("请选择有效的成员身份")
	}
	admins := 0
	for user, role := range p.Members {
		if user != b.User && role == "admin" {
			admins++
		}
	}
	if p.Members[b.User] == "admin" && b.Role != "admin" && admins == 0 {
		return invalid("请至少保留一位项目管理员")
	}
	if b.Role == "none" {
		delete(p.Members, b.User)
	} else {
		p.Members[b.User] = b.Role
	}
	s.record(u, "更新了「"+p.Name+"」的项目成员")
	return nil
}
func (s *workspace) record(u, msg string) {
	name := u
	for _, p := range people {
		if p.ID == u {
			name = p.Name
		}
	}
	s.activity = append([]string{name + " " + msg}, s.activity...)
	if len(s.activity) > 8 {
		s.activity = s.activity[:8]
	}
}

// No HTTP dependency: list projection, mutation and direct Go callers all use
// the same application authorization. This small dataset is filtered per object;
// production repositories should apply query plans before pagination/counts.
type documentView struct {
	document
	CanEdit   bool         `json:"can_edit"`
	CanManage bool         `json:"can_manage"`
	Source    string       `json:"source"`
	Moves     []moveOption `json:"moves"`
}
type projectView struct {
	project
	CanManage bool `json:"can_manage"`
}
type workspaceView struct {
	User         string         `json:"user"`
	People       []person       `json:"people"`
	Projects     []projectView  `json:"projects"`
	Folders      []folder       `json:"folders"`
	Documents    []documentView `json:"documents"`
	Activity     []string       `json:"activity"`
	CanConfigure bool           `json:"can_configure"`
	CanDocuments bool           `json:"can_documents"`
	CanProjects  bool           `json:"can_projects"`
	CanMove      bool           `json:"can_move"`
}

func (s *workspace) view(ctx context.Context, u string) (workspaceView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := workspaceView{User: u, People: people, Projects: []projectView{}, Folders: []folder{}, Documents: []documentView{}, Activity: []string{}}
	for code, target := range map[string]*bool{"workspace:manage": &v.CanConfigure, "document:read": &v.CanDocuments, "project:read": &v.CanProjects, "document:move": &v.CanMove} {
		allowed, err := s.feature(ctx, u, code)
		if err != nil {
			return v, err
		}
		*target = allowed
	}
	visibleFolders := map[string]bool{}
	visibleProjects := map[string]bool{}
	for _, p := range s.projects {
		ok, err := s.allowed(ctx, u, "project:read", "project", p.ID)
		if err != nil {
			return v, err
		}
		if ok {
			visibleProjects[p.ID] = true
		}
	}
	for _, d := range s.documents {
		ok, err := s.allowed(ctx, u, "document:read", "document", d.ID)
		if err != nil {
			return v, err
		}
		if !ok {
			continue
		}
		f := s.findFolder(d.Folder)
		visibleFolders[f.ID] = true
		visibleProjects[f.Project] = true
		edit, err := s.allowed(ctx, u, "document:edit", "document", d.ID)
		if err != nil {
			return v, err
		}
		manage, err := s.allowed(ctx, u, "document:manage", "document", d.ID)
		if err != nil {
			return v, err
		}
		copy := d
		copy.Shares = map[string]string{}
		if manage {
			for k, r := range d.Shares {
				copy.Shares[k] = r
			}
		}
		source := "继承自「" + s.findProject(f.Project).Name + " / " + f.Name + "」"
		if d.Independent {
			source = "独立管理 · 不继承上级权限"
		}
		if d.Owner == u {
			source = "你是文档负责人"
		} else if role, ok := d.Shares[u]; ok {
			source = "直接分享给你 · " + map[string]string{"viewer": "可查看", "editor": "可编辑"}[role] + "（编辑已包含查看）"
		}
		dv := documentView{document: copy, CanEdit: edit, CanManage: manage, Source: source, Moves: []moveOption{}}
		for _, target := range s.folders {
			// Do not reveal names/locations of inaccessible destination projects.
			browse, err := s.allowed(ctx, u, "folder:read", "folder", target.ID)
			if err != nil {
				return v, err
			}
			if !browse {
				continue
			}
			option, err := s.evaluateMove(ctx, u, &d, &target)
			if err != nil {
				return v, err
			}
			dv.Moves = append(dv.Moves, option)
		}
		v.Documents = append(v.Documents, dv)
	}
	for _, f := range s.folders {
		if visibleProjects[f.Project] {
			ok, err := s.allowed(ctx, u, "folder:read", "folder", f.ID)
			if err != nil {
				return v, err
			}
			if ok {
				visibleFolders[f.ID] = true
			}
		}
		if visibleFolders[f.ID] {
			v.Folders = append(v.Folders, f)
		}
	}
	for _, p := range s.projects {
		if !visibleProjects[p.ID] {
			continue
		}
		manage, err := s.allowed(ctx, u, "project:manage", "project", p.ID)
		if err != nil {
			return v, err
		}
		copy := p
		copy.Members = map[string]string{}
		if manage {
			for k, r := range p.Members {
				copy.Members[k] = r
			}
		}
		v.Projects = append(v.Projects, projectView{copy, manage})
	}
	// Keep the global activity log server-side: it can reveal private document names.
	return v, nil
}
