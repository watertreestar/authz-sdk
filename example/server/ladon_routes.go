package server

import (
	"github.com/gin-gonic/gin"
	"github.com/ory/ladon"
	"github.com/ory/ladon/manager/memory"
	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	authzladon "github.com/watertreestar/authz-sdk/authz/ladon"
	"github.com/watertreestar/authz-sdk/grant"
	gateway "github.com/watertreestar/authz-sdk/middleware/gin"
	"github.com/watertreestar/authz-sdk/resource"
	"net/http"
)

func (h *Host) registerLadonRoutes() error {
	reg := core.NewRegistry()
	if e := reg.RegisterCapability(core.Capability{Code: "orders", Name: "Orders"}); e != nil {
		return e
	}
	if e := reg.RegisterPermission(core.Permission{Code: "order:read", Name: "Read", Capability: "orders"}); e != nil {
		return e
	}
	if e := reg.RegisterPermission(core.Permission{Code: "order:cancel", Name: "Cancel", Capability: "orders", DependsOn: []string{"order:read"}}); e != nil {
		return e
	}
	store := grant.NewMemoryStore()
	policies := memory.NewMemoryManager()
	engine := &ladon.Ladon{Manager: policies}
	authorizer, e := authzladon.New(engine, store, reg)
	if e != nil {
		return e
	}
	h.admin("POST /admin/ladon/roles", func(r *http.Request) (any, []any, error) {
		v, e := body[grant.Role](r)
		if e != nil {
			return nil, nil, e
		}
		e = store.PutRole(r.Context(), v)
		return v, nil, e
	})
	h.admin("POST /admin/ladon/permissions", func(r *http.Request) (any, []any, error) {
		v, e := body[grant.RolePermission](r)
		if e != nil {
			return nil, nil, e
		}
		e = store.AttachPermission(r.Context(), v)
		return v, nil, e
	})
	h.admin("POST /admin/ladon/assignments", func(r *http.Request) (any, []any, error) {
		v, e := body[grant.SubjectRole](r)
		if e != nil {
			return nil, nil, e
		}
		e = store.AssignRole(r.Context(), v)
		return v, nil, e
	})
	h.admin("POST /admin/ladon/policies", func(r *http.Request) (any, []any, error) {
		v, e := body[struct {
			ID, TenantID, Permission, Effect string
			Subject                          authn.Principal
			Resource                         resource.Resource
		}](r)
		if e != nil {
			return nil, nil, e
		}
		effect := ladon.AllowAccess
		if v.Effect == "deny" {
			effect = ladon.DenyAccess
		}
		p := authzladon.NewTenantPolicy(v.ID, v.TenantID, authzladon.SubjectKey(v.Subject), v.Permission, v.Resource.URI(), effect)
		e = policies.Create(r.Context(), p)
		return map[string]string{"id": v.ID}, nil, e
	})
	h.admin("POST /admin/ladon/check", func(r *http.Request) (any, []any, error) {
		v, e := body[struct {
			Subject    authn.Principal
			Permission string
			Resource   resource.Resource
		}](r)
		if e != nil {
			return nil, nil, e
		}
		d, e := authorizer.Authorize(r.Context(), v.Subject, v.Permission, v.Resource)
		return d, nil, e
	})
	// A real Gin engine is mounted on the same HTTP server. Caller identity is
	// authenticated with the host demo Basic login, not supplied as a Principal.
	gin.SetMode(gin.ReleaseMode)
	g := gin.New()
	router, e := gateway.NewRouter(g.Group("/gin"), reg, func(permission string) gin.HandlerFunc {
		return func(c *gin.Context) {
			id, pw, ok := c.Request.BasicAuth()
			if !ok || id != "alice" || !equal(pw, "alice-password") {
				c.AbortWithStatus(401)
				return
			}
			h.DB.mu.Lock()
			defer h.DB.mu.Unlock()
			target := resource.Resource{TenantID: "acme", AppID: "orders", Kind: "order", ID: c.Param("id")}
			d, e := authorizer.Authorize(c.Request.Context(), authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "acme"}, permission, target)
			if e != nil || !d.Allowed() {
				c.AbortWithStatus(403)
				return
			}
			c.Next()
		}
	})
	if e != nil {
		return e
	}
	if e = router.GET("/orders/:id", "order:read", func(c *gin.Context) { c.JSON(200, gin.H{"id": c.Param("id")}) }); e != nil {
		return e
	}
	h.mux.Handle("/gin/", g)
	h.admin("POST /admin/gin/register-conflict", func(r *http.Request) (any, []any, error) {
		before := len(reg.Metadata().APIs)
		err := router.GET("/orders/:id", "order:read", func(c *gin.Context) { c.Status(204) })
		return map[string]any{"rejected": err != nil, "metadata_unchanged": before == len(reg.Metadata().APIs)}, nil, nil
	})
	h.admin("GET /admin/gin/metadata", func(r *http.Request) (any, []any, error) { return reg.Metadata(), nil, nil })
	return nil
}
