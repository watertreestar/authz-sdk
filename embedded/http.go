package embedded

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/middleware/httpauth"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/ticket"
)

type contextKey struct{}

// Authorization contains no user login or credential digest. It describes only
// the checked embedded grant; handlers must use its exact authorized resource.
type Authorization struct {
	GrantID                         string
	Scope                           ticket.Scope
	FrameID, ParentOrigin, Audience string
	Capabilities                    []Capability
	ExpiresAt                       time.Time
}

func FromContext(ctx context.Context) (Authorization, bool) {
	a, ok := ctx.Value(contextKey{}).(Authorization)
	a.Capabilities = slices.Clone(a.Capabilities)
	return a, ok
}
func WithoutAuthorization(ctx context.Context) context.Context {
	return context.WithValue(ctx, contextKey{}, struct{}{})
}

// Require uses the explicit Authorization: Embed scheme, never cookies or a
// normal user Bearer token. Adapters for chi and Gin reuse this HTTP boundary.
func Require(service *Service, permission string, resolve func(*http.Request) (resource.Resource, error), respond httpauth.ErrorResponder) (func(http.Handler) http.Handler, error) {
	if service == nil || !ticket.ValidID(permission) || strings.Contains(permission, "*") || resolve == nil {
		return nil, ErrInvalid
	}
	if respond == nil {
		respond = func(w http.ResponseWriter, _ *http.Request, status int, _ error) {
			http.Error(w, http.StatusText(status), status)
		}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			r = r.WithContext(WithoutAuthorization(httpauth.WithoutSecurityContext(r.Context())))
			origins := r.Header.Values("Origin")
			if len(origins) > 1 || (len(origins) == 1 && origins[0] != service.origin) {
				respond(w, r, http.StatusForbidden, ErrDenied)
				return
			}
			values := r.Header.Values("Authorization")
			if len(values) != 1 {
				respond(w, r, 401, ErrCredential)
				return
			}
			fields := strings.Fields(values[0])
			if len(fields) != 2 || fields[0] != "Embed" {
				respond(w, r, 401, ErrCredential)
				return
			}
			target, err := resolve(r)
			if err != nil {
				respond(w, r, httpauth.MapError(err).Status, err)
				return
			}
			grant, err := service.Check(r.Context(), fields[1], permission, target)
			if err != nil {
				respond(w, r, httpauth.MapError(err).Status, err)
				return
			}
			a := Authorization{GrantID: grant.Credential.ID, Scope: grant.Credential.Binding.Scope, FrameID: grant.FrameID, ParentOrigin: grant.ParentOrigin, Audience: grant.Audience, Capabilities: slices.Clone(grant.Capabilities), ExpiresAt: grant.Credential.ExpiresAt}
			ctx := context.WithValue(r.Context(), contextKey{}, a)
			ctx = httpauth.WithAuthorizedResource(ctx, target)
			w.Header().Set("Cache-Control", "no-store")
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}, nil
}

func FrameAncestors(origins []string) (string, error) {
	if len(origins) == 0 {
		return "frame-ancestors 'none'", nil
	}
	if len(origins) > 32 {
		return "", ErrInvalid
	}
	seen := map[string]bool{}
	for _, o := range origins {
		if !ValidOrigin(o) || seen[o] {
			return "", ErrInvalid
		}
		seen[o] = true
	}
	return "frame-ancestors " + strings.Join(origins, " "), nil
}
