package httpauth

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/watertreestar/authz-sdk/sdkerr"
	"github.com/watertreestar/authz-sdk/security/policy"
)

// PolicyCompiler is implemented by security.Runtime. Framework adapters use
// this interface to share policy semantics without importing each other.
type PolicyCompiler interface {
	Compile(policy.Policy) (func(http.Handler) http.Handler, error)
}

type Route struct {
	Method string
	Path   string
	Policy policy.Policy
}

// RouteSet records only successfully registered routes. Registration is a
// startup operation; native routers must not be mutated while serving traffic.
type RouteSet struct {
	mu       sync.Mutex
	compiler PolicyCompiler
	routes   map[string]Route
}

func NewRouteSet(compiler PolicyCompiler) (*RouteSet, error) {
	if compiler == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	return &RouteSet{compiler: compiler, routes: map[string]Route{}}, nil
}

// Register compiles before calling the native registrar. Any returned error
// is a startup failure: do not serve a partially configured native router.
func (s *RouteSet) Register(method, path string, p policy.Policy, register func(func(http.Handler) http.Handler) error) (err error) {
	if s == nil || register == nil {
		return sdkerr.ErrInvalidConfiguration
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if method != strings.ToUpper(method) || !validHeaderName(method) || path == "" || !strings.HasPrefix(path, "/") || path != strings.TrimSpace(path) || strings.ContainsAny(path, "\t\r\n\x00") {
		return sdkerr.ErrInvalidArgument
	}
	key := method + " " + path
	if _, exists := s.routes[key]; exists {
		return fmt.Errorf("%w: duplicate route %s", sdkerr.ErrInvalidConfiguration, key)
	}
	if _, err := p.Definition(); err != nil {
		return err
	}
	wrap, err := s.compiler.Compile(p)
	if err != nil {
		return err
	}
	if wrap == nil {
		return sdkerr.ErrInvalidConfiguration
	}
	defer func() {
		if recover() != nil {
			err = fmt.Errorf("%w: native route registration failed for %s", sdkerr.ErrInvalidConfiguration, key)
		}
	}()
	if err := register(wrap); err != nil {
		return err
	}
	s.routes[key] = Route{Method: method, Path: path, Policy: p}
	return nil
}

func (s *RouteSet) Routes() []Route {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	routes := make([]Route, 0, len(s.routes))
	for _, route := range s.routes {
		routes = append(routes, route)
	}
	slices.SortFunc(routes, func(a, b Route) int {
		if a.Path != b.Path {
			return strings.Compare(a.Path, b.Path)
		}
		return strings.Compare(a.Method, b.Method)
	})
	return routes
}

type Routes struct {
	mux *http.ServeMux
	set *RouteSet
}

func Bind(mux *http.ServeMux, compiler PolicyCompiler) (*Routes, error) {
	if mux == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	set, err := NewRouteSet(compiler)
	if err != nil {
		return nil, err
	}
	return &Routes{mux: mux, set: set}, nil
}

func (r *Routes) Handle(method, path string, p policy.Policy, handler http.Handler) error {
	if r == nil || handler == nil {
		return sdkerr.ErrInvalidArgument
	}
	if h, ok := handler.(http.HandlerFunc); ok && h == nil {
		return sdkerr.ErrInvalidArgument
	}
	return r.set.Register(method, path, p, func(wrap func(http.Handler) http.Handler) error {
		r.mux.Handle(method+" "+path, wrap(handler))
		return nil
	})
}

func (r *Routes) Routes() []Route { return r.set.Routes() }
func (r *Routes) GET(path string, p policy.Policy, h http.HandlerFunc) error {
	return r.Handle(http.MethodGet, path, p, h)
}
func (r *Routes) POST(path string, p policy.Policy, h http.HandlerFunc) error {
	return r.Handle(http.MethodPost, path, p, h)
}
func (r *Routes) PUT(path string, p policy.Policy, h http.HandlerFunc) error {
	return r.Handle(http.MethodPut, path, p, h)
}
func (r *Routes) PATCH(path string, p policy.Policy, h http.HandlerFunc) error {
	return r.Handle(http.MethodPatch, path, p, h)
}
func (r *Routes) DELETE(path string, p policy.Policy, h http.HandlerFunc) error {
	return r.Handle(http.MethodDelete, path, p, h)
}
func (r *Routes) HEAD(path string, p policy.Policy, h http.HandlerFunc) error {
	return r.Handle(http.MethodHead, path, p, h)
}
func (r *Routes) OPTIONS(path string, p policy.Policy, h http.HandlerFunc) error {
	return r.Handle(http.MethodOptions, path, p, h)
}
