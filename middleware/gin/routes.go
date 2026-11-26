package gin

import (
	"net/http"

	"github.com/watertreestar/authz-sdk/middleware/httpauth"
	"github.com/watertreestar/authz-sdk/sdkerr"
	"github.com/watertreestar/authz-sdk/security/policy"

	ginframework "github.com/gin-gonic/gin"
)

type Routes struct {
	group ginframework.IRouter
	set   *httpauth.RouteSet
}

// Bind accepts either an Engine or RouterGroup. Gin-native handlers and path
// patterns are retained; policy execution is shared with net/http and chi.
func Bind(group ginframework.IRouter, compiler httpauth.PolicyCompiler) (*Routes, error) {
	if group == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	set, err := httpauth.NewRouteSet(compiler)
	if err != nil {
		return nil, err
	}
	return &Routes{group: group, set: set}, nil
}

func (r *Routes) Handle(method, path string, p policy.Policy, handlers ...ginframework.HandlerFunc) error {
	if r == nil || len(handlers) == 0 {
		return sdkerr.ErrInvalidArgument
	}
	for _, handler := range handlers {
		if handler == nil {
			return sdkerr.ErrInvalidArgument
		}
	}
	fullPath := path
	if base, ok := r.group.(interface{ BasePath() string }); ok {
		fullPath = joinRoutePath(base.BasePath(), path)
	}
	return r.set.Register(method, fullPath, p, func(wrap func(http.Handler) http.Handler) error {
		secured := adaptAuthorization(wrap)
		all := make([]ginframework.HandlerFunc, 0, len(handlers)+1)
		all = append(all, func(c *ginframework.Context) {
			for _, param := range c.Params {
				c.Request.SetPathValue(param.Key, param.Value)
			}
			secured(c)
		})
		all = append(all, handlers...)
		r.group.Handle(method, path, all...)
		return nil
	})
}

func (r *Routes) Routes() []httpauth.Route { return r.set.Routes() }
func (r *Routes) GET(path string, p policy.Policy, h ...ginframework.HandlerFunc) error {
	return r.Handle(http.MethodGet, path, p, h...)
}
func (r *Routes) POST(path string, p policy.Policy, h ...ginframework.HandlerFunc) error {
	return r.Handle(http.MethodPost, path, p, h...)
}
func (r *Routes) PUT(path string, p policy.Policy, h ...ginframework.HandlerFunc) error {
	return r.Handle(http.MethodPut, path, p, h...)
}
func (r *Routes) PATCH(path string, p policy.Policy, h ...ginframework.HandlerFunc) error {
	return r.Handle(http.MethodPatch, path, p, h...)
}
func (r *Routes) DELETE(path string, p policy.Policy, h ...ginframework.HandlerFunc) error {
	return r.Handle(http.MethodDelete, path, p, h...)
}
func (r *Routes) HEAD(path string, p policy.Policy, h ...ginframework.HandlerFunc) error {
	return r.Handle(http.MethodHead, path, p, h...)
}
func (r *Routes) OPTIONS(path string, p policy.Policy, h ...ginframework.HandlerFunc) error {
	return r.Handle(http.MethodOptions, path, p, h...)
}
