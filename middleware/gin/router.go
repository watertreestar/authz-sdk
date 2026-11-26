package gin

import (
	"fmt"
	"strings"
	"sync"

	authz "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/sdkerr"

	ginframework "github.com/gin-gonic/gin"
)

// PermissionMiddleware builds the authorization handler for one permission.
type PermissionMiddleware func(permission string) ginframework.HandlerFunc

// Router registers Gin routes and API-to-permission metadata together. It is
// an optional helper; hosts may keep explicit Gin registration when preferred.
type Router struct {
	group    *ginframework.RouterGroup
	registry *authz.Registry
	require  PermissionMiddleware
	mu       sync.Mutex
}

func NewRouter(group *ginframework.RouterGroup, registry *authz.Registry, require PermissionMiddleware) (*Router, error) {
	if group == nil || registry == nil || require == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	return &Router{group: group, registry: registry, require: require}, nil
}

func (r *Router) Handle(method, path, permission string, handlers ...ginframework.HandlerFunc) (err error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	method, path, permission = strings.ToUpper(strings.TrimSpace(method)), strings.TrimSpace(path), strings.TrimSpace(permission)
	if method == "" || path == "" || permission == "" || len(handlers) == 0 {
		return sdkerr.ErrInvalidArgument
	}
	fullPath := joinRoutePath(r.group.BasePath(), path)
	api := authz.API{Method: method, Path: fullPath, Permission: permission}
	registered := false
	defer func() {
		if recovered := recover(); recovered != nil {
			if registered {
				r.registry.UnregisterAPI(api)
			}
			err = fmt.Errorf("%w: gin route registration failed", sdkerr.ErrInvalidArgument)
		}
	}()
	permissionHandler := r.require(permission)
	if permissionHandler == nil {
		return sdkerr.ErrInvalidConfiguration
	}
	if err := r.registry.RegisterAPI(api); err != nil {
		return err
	}
	registered = true
	all := make([]ginframework.HandlerFunc, 0, len(handlers)+1)
	all = append(all, permissionHandler)
	all = append(all, handlers...)
	r.group.Handle(method, path, all...)
	return nil
}

func (r *Router) GET(path, permission string, handlers ...ginframework.HandlerFunc) error {
	return r.Handle("GET", path, permission, handlers...)
}

func (r *Router) POST(path, permission string, handlers ...ginframework.HandlerFunc) error {
	return r.Handle("POST", path, permission, handlers...)
}

func (r *Router) PUT(path, permission string, handlers ...ginframework.HandlerFunc) error {
	return r.Handle("PUT", path, permission, handlers...)
}

func (r *Router) PATCH(path, permission string, handlers ...ginframework.HandlerFunc) error {
	return r.Handle("PATCH", path, permission, handlers...)
}

func (r *Router) DELETE(path, permission string, handlers ...ginframework.HandlerFunc) error {
	return r.Handle("DELETE", path, permission, handlers...)
}

func joinRoutePath(base, path string) string {
	base = strings.TrimSuffix(strings.TrimSpace(base), "/")
	path = "/" + strings.TrimPrefix(path, "/")
	if base == "" {
		return path
	}
	return base + path
}
