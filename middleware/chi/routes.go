// Package chi adapts declarative security policies to chi's native router.
package chi

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/watertreestar/authz-sdk/middleware/httpauth"
	"github.com/watertreestar/authz-sdk/sdkerr"
	"github.com/watertreestar/authz-sdk/security/policy"

	chiframework "github.com/go-chi/chi/v5"
)

type Routes struct {
	router chiframework.Router
	set    *httpauth.RouteSet
}

// Bind also accepts a router supplied by chi.Route/Group. Patterns retain chi
// semantics. Resource resolvers can use request.PathValue on all three adapters.
func Bind(router chiframework.Router, compiler httpauth.PolicyCompiler) (*Routes, error) {
	if router == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	set, err := httpauth.NewRouteSet(compiler)
	if err != nil {
		return nil, err
	}
	return &Routes{router: router, set: set}, nil
}

func (r *Routes) Handle(method, path string, p policy.Policy, handler http.Handler) error {
	if r == nil || handler == nil {
		return sdkerr.ErrInvalidArgument
	}
	if h, ok := handler.(http.HandlerFunc); ok && h == nil {
		return sdkerr.ErrInvalidArgument
	}
	return r.set.Register(method, path, p, func(wrap func(http.Handler) http.Handler) error {
		// chi normally overwrites duplicate endpoints, including renamed path
		// parameters. Reject that at startup so a second Bind cannot silently
		// replace the security policy of an existing route.
		shape, err := patternShape(path)
		if err != nil {
			return err
		}
		if err := chiframework.Walk(r.router, func(existingMethod, existingPath string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
			existingShape, err := patternShape(existingPath)
			if err != nil {
				return err
			}
			if existingMethod == method && existingShape == shape {
				return fmt.Errorf("%w: duplicate native chi route", sdkerr.ErrInvalidConfiguration)
			}
			return nil
		}); err != nil {
			return err
		}
		secured := wrap(handler)
		r.router.Method(method, path, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			if route := chiframework.RouteContext(q.Context()); route != nil {
				for i, name := range route.URLParams.Keys {
					q.SetPathValue(name, route.URLParams.Values[i])
				}
			}
			secured.ServeHTTP(w, q)
		}))
		return nil
	})
}

// patternShape drops parameter names solely for duplicate detection. Native
// chi still owns all matching and validates the actual pattern. Balanced braces
// preserve regex quantifiers; regex anchors are normalized as chi does.
func patternShape(pattern string) (string, error) {
	var out strings.Builder
	for len(pattern) > 0 {
		start := strings.IndexByte(pattern, '{')
		if start < 0 {
			out.WriteString(pattern)
			break
		}
		out.WriteString(pattern[:start])
		depth, end := 1, start+1
		for ; end < len(pattern) && depth > 0; end++ {
			if pattern[end] == '{' {
				depth++
			}
			if pattern[end] == '}' {
				depth--
			}
		}
		if depth != 0 {
			return "", sdkerr.ErrInvalidArgument
		}
		_, expression, regex := strings.Cut(pattern[start+1:end-1], ":")
		out.WriteByte('{')
		if regex {
			out.WriteByte(':')
			if expression != "" {
				if !strings.HasPrefix(expression, "^") {
					expression = "^" + expression
				}
				if !strings.HasSuffix(expression, "$") {
					expression += "$"
				}
			}
			out.WriteString(expression)
		}
		out.WriteByte('}')
		pattern = pattern[end:]
	}
	return out.String(), nil
}

func (r *Routes) Routes() []httpauth.Route { return r.set.Routes() }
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
