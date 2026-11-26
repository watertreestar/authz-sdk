package sharing

import (
	"context"
	"net/http"
	"strings"

	"github.com/watertreestar/authz-sdk/embedded"
	"github.com/watertreestar/authz-sdk/middleware/httpauth"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/ticket"
)

type contextKey struct{}

func FromContext(ctx context.Context) (Authorization, bool) {
	a, ok := ctx.Value(contextKey{}).(Authorization)
	a.Capabilities = cloneCaps(a.Capabilities)
	return a, ok
}
func WithoutAuthorization(ctx context.Context) context.Context {
	return context.WithValue(ctx, contextKey{}, struct{}{})
}

// HTTPPolicy uses no anonymous Principal and never falls back from an invalid
// share credential to anonymous access. Read operations allow GET/HEAD only;
// write operations require explicit route and publication opt-in plus same-origin
// HTTP requests. The host must classify actions truthfully and enforce data scope.
type HTTPPolicy struct {
	Service     *Service
	Permission  string
	Operation   Operation
	Publication func(*http.Request) (string, error) // non-nil selects anonymous mode
	Resource    func(*http.Request) (resource.Resource, error)
	Respond     httpauth.ErrorResponder
}

func (p HTTPPolicy) Compile() (func(http.Handler) http.Handler, error) {
	if p.Service == nil || !ticket.ValidID(p.Permission) || strings.Contains(p.Permission, "*") || (p.Operation != Read && p.Operation != Write) || p.Resource == nil {
		return nil, ErrInvalid
	}
	if p.Respond == nil {
		p.Respond = func(w http.ResponseWriter, _ *http.Request, status int, _ error) {
			http.Error(w, http.StatusText(status), status)
		}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			r = r.WithContext(WithoutAuthorization(embedded.WithoutAuthorization(httpauth.WithoutSecurityContext(r.Context()))))
			deny := func(err error) { p.Respond(w, r, httpauth.MapError(err).Status, err) }
			origins := r.Header.Values("Origin")
			if len(origins) > 1 || (len(origins) == 1 && origins[0] != p.Service.origin) {
				deny(ErrDenied)
				return
			}
			readMethod := r.Method == http.MethodGet || r.Method == http.MethodHead
			if (p.Operation == Read && !readMethod) || (p.Operation == Write && (readMethod || r.Method == http.MethodOptions || len(origins) != 1)) {
				deny(ErrDenied)
				return
			}
			var raw, id string
			var err error
			if p.Publication != nil {
				id, err = p.Publication(r)
			} else {
				values := r.Header.Values("Authorization")
				if len(values) != 1 {
					deny(ErrCredential)
					return
				}
				fields := strings.Fields(values[0])
				if len(fields) != 2 || fields[0] != "Share" {
					deny(ErrCredential)
					return
				}
				raw = fields[1]
			}
			if err != nil {
				deny(err)
				return
			}
			target, err := p.Resource(r)
			if err != nil {
				deny(err)
				return
			}
			var a Authorization
			if p.Publication != nil {
				a, err = p.Service.CheckAnonymous(r.Context(), id, p.Permission, target, p.Operation)
			} else {
				a, err = p.Service.Check(r.Context(), raw, p.Permission, target, p.Operation)
			}
			if err != nil {
				deny(err)
				return
			}
			if p.Operation == Write && a.Access != ReadWrite {
				deny(ErrDenied)
				return
			}
			ctx := context.WithValue(r.Context(), contextKey{}, a)
			ctx = httpauth.WithAuthorizedResource(ctx, target)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}, nil
}
