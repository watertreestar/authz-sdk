package server

import (
	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/appreg"
	"github.com/watertreestar/authz-sdk/authn"
	resource "github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/tenant"
	"net/http"
	"time"
)

func (h *Host) registerTenant(reg *core.Registry, tm *tenant.Machine, am *appreg.Machine) {
	h.admin("POST /admin/tenants", func(r *http.Request) (any, []any, error) {
		v, e := body[tenant.Tenant](r)
		if e != nil {
			return nil, nil, e
		}
		n, ev, e := tm.CreateTenant(h.DB.domains.Tenant, v, "admin")
		if e == nil {
			h.DB.domains.Tenant = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/projects", func(r *http.Request) (any, []any, error) {
		v, e := body[tenant.Project](r)
		if e != nil {
			return nil, nil, e
		}
		n, ev, e := tm.CreateProject(h.DB.domains.Tenant, v, "admin")
		if e == nil {
			h.DB.domains.Tenant = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/roles", func(r *http.Request) (any, []any, error) {
		v, e := body[tenant.Role](r)
		if e != nil {
			return nil, nil, e
		}
		n, ev, e := tm.PutRole(h.DB.domains.Tenant, v, "admin")
		if e == nil {
			h.DB.domains.Tenant = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/assignments", func(r *http.Request) (any, []any, error) {
		v, e := body[tenant.RoleAssignment](r)
		if e != nil {
			return nil, nil, e
		}
		n, ev, e := tm.AssignRole(h.DB.domains.Tenant, v, "admin")
		if e == nil {
			h.DB.domains.Tenant = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/entitlements", func(r *http.Request) (any, []any, error) {
		v, e := body[struct{ TenantID, Module string }](r)
		if e != nil {
			return nil, nil, e
		}
		n, ev, e := tm.EntitleModule(h.DB.domains.Tenant, v.TenantID, v.Module, "admin")
		if e == nil {
			h.DB.domains.Tenant = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/authorize", func(r *http.Request) (any, []any, error) {
		v, e := body[struct {
			Subject    authn.Principal
			Permission string
			Resource   resource.Resource
		}](r)
		if e != nil {
			return nil, nil, e
		}
		ev, e := tenant.NewEvaluator(reg)
		if e != nil {
			return nil, nil, e
		}
		d, e := ev.Authorize(h.DB.domains.Tenant, v.Subject, v.Permission, v.Resource)
		return d, nil, e
	})
	h.admin("POST /admin/registry/revocation-plan", func(r *http.Request) (any, []any, error) {
		v, e := body[struct {
			Current, Remove []string
			Force           bool
		}](r)
		if e != nil {
			return nil, nil, e
		}
		p, c, e := reg.PlanModuleRevocation(v.Current, v.Remove, v.Force)
		return map[string]any{"plan": p, "conflicts": c}, nil, e
	})
	h.admin("POST /admin/apps", func(r *http.Request) (any, []any, error) {
		v, e := body[appreg.App](r)
		if e != nil {
			return nil, nil, e
		}
		n, ev, e := am.Register(h.DB.domains.Apps, v, "admin")
		if e == nil {
			h.DB.domains.Apps = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/apps/{id}/publish", func(r *http.Request) (any, []any, error) {
		n, ev, e := am.SetPublished(h.DB.domains.Apps, r.PathValue("id"), true, "admin")
		if e == nil {
			h.DB.domains.Apps = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/installations", func(r *http.Request) (any, []any, error) {
		v, e := body[appreg.Installation](r)
		if e != nil {
			return nil, nil, e
		}
		n, ev, e := am.Install(h.DB.domains.Apps, h.DB.domains.Tenant, v)
		if e == nil {
			h.DB.domains.Apps = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/installations/{tenant}/{app}/status", func(r *http.Request) (any, []any, error) {
		v, e := body[struct{ Status tenant.Status }](r)
		if e != nil {
			return nil, nil, e
		}
		n, ev, e := am.SetInstallationStatus(h.DB.domains.Apps, r.PathValue("tenant"), r.PathValue("app"), v.Status, "admin")
		if e == nil {
			h.DB.domains.Apps = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/installations/{tenant}/{app}/uninstall", func(r *http.Request) (any, []any, error) {
		n, ev, e := am.Uninstall(h.DB.domains.Apps, r.PathValue("tenant"), r.PathValue("app"), "admin")
		if e == nil {
			h.DB.domains.Apps = n
		}
		return n, events(ev), e
	})
	h.admin("GET /admin/installations/{tenant}/{app}/client", func(r *http.Request) (any, []any, error) {
		c, e := appreg.Client(h.DB.domains.Apps, r.PathValue("tenant"), r.PathValue("app"))
		return c, nil, e
	})
	h.admin("POST /admin/app-grants", func(r *http.Request) (any, []any, error) {
		v, e := body[appreg.AppGrant](r)
		if e != nil {
			return nil, nil, e
		}
		n, ev, e := am.RequestAppGrant(h.DB.domains.Apps, v)
		if e == nil {
			h.DB.domains.Apps = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/app-grants/{id}/approve", func(r *http.Request) (any, []any, error) {
		v, e := body[struct {
			Permissions, Audiences []string
			ExpiresAt              time.Time
		}](r)
		if e != nil {
			return nil, nil, e
		}
		n, ev, e := am.ApproveAppGrant(h.DB.domains.Apps, r.PathValue("id"), v.Permissions, v.Audiences, v.ExpiresAt, "admin")
		if e == nil {
			h.DB.domains.Apps = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/app-grants/{id}/{action}", func(r *http.Request) (any, []any, error) {
		var n appreg.State
		var ev []appreg.Event
		var e error
		if r.PathValue("action") == "activate" {
			n, ev, e = am.ActivateAppGrant(h.DB.domains.Apps, r.PathValue("id"), "admin")
		} else {
			n, ev, e = am.RevokeAppGrant(h.DB.domains.Apps, r.PathValue("id"), "admin")
		}
		if e == nil {
			h.DB.domains.Apps = n
		}
		return n, events(ev), e
	})
	h.admin("GET /admin/app-grants/{id}", func(r *http.Request) (any, []any, error) {
		v, e := appreg.ActiveAppGrant(h.DB.domains.Apps, r.PathValue("id"), time.Now())
		return v, nil, e
	})
}
