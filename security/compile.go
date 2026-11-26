package security

import (
	"context"
	"fmt"
	"net/http"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	authorization "github.com/watertreestar/authz-sdk/authz"
	"github.com/watertreestar/authz-sdk/embedded"
	"github.com/watertreestar/authz-sdk/middleware/httpauth"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/safewindow"
	"github.com/watertreestar/authz-sdk/sdkerr"
	"github.com/watertreestar/authz-sdk/security/policy"
	"github.com/watertreestar/authz-sdk/sharing"
)

// Compile validates a declaration before route registration. The resulting
// middleware performs authentication, CSRF, step-up, authorization and required
// data enforcement in that order. A Public route always has an anonymous context.
func (r *Runtime) Compile(p policy.Policy) (func(http.Handler) http.Handler, error) {
	wrap, err := r.compile(p)
	if err != nil {
		return nil, err
	}
	return func(next http.Handler) http.Handler {
		secured := wrap(next)
		return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			secured.ServeHTTP(w, q.WithContext(sharing.WithoutAuthorization(embedded.WithoutAuthorization(q.Context()))))
		})
	}, nil
}

func (r *Runtime) compile(p policy.Policy) (func(http.Handler) http.Handler, error) {
	if r == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	d, err := p.Definition()
	if err != nil {
		return nil, err
	}
	if d.Mode == policy.EmbeddedMode {
		service := r.embeddings[d.EmbedProfile]
		return embedded.Require(service, d.EmbedPermission, d.Resolve, r.respond)
	}
	if d.Mode == policy.AnonymousMode || d.Mode == policy.SharedMode {
		operation := sharing.Read
		if d.Write {
			operation = sharing.Write
		}
		return (sharing.HTTPPolicy{Service: r.shares[d.ShareProfile], Permission: d.SharePermission, Operation: operation, Publication: d.Publication, Resource: d.Resolve, Respond: r.respond}).Compile()
	}
	if d.Mode == policy.PublicMode {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
				next.ServeHTTP(w, q.WithContext(httpauth.WithoutSecurityContext(q.Context())))
			})
		}, nil
	}
	s, ok := r.systems[d.AccountSystem]
	if !ok {
		return nil, fmt.Errorf("%w: unknown route account system %q", sdkerr.ErrInvalidConfiguration, d.AccountSystem)
	}
	authenticate := httpauth.Authentication(s.account, s.request, r.respond)
	if d.Mode == policy.OptionalMode {
		authenticate = httpauth.OptionalAuthentication(s.account, s.request, r.respond)
	}
	var authorize func(http.Handler) http.Handler
	if d.Expression != nil {
		if s.checker == nil {
			return nil, fmt.Errorf("%w: route needs an authorizer", sdkerr.ErrInvalidConfiguration)
		}
		var gate core.SecurityAuthorizer = expressionAuthorizer{checker: s.checker, expression: *d.Expression}
		if d.Scene != "" {
			gate, err = safewindow.NewAuthorizer(safewindow.AuthorizerConfig{Base: gate, Provider: s.safe, Scenes: map[string]string{"route": d.Scene}, Clock: r.now})
			if err != nil {
				return nil, err
			}
		}
		applier := d.Enforcement
		if applier == nil {
			applier = s.enforcement
		}
		authorize = httpauth.RequireSecurityWithEnforcementPlan(gate, "route", d.Resolve, authn.StepUpRequirement{}, applier, r.respond)
	}
	return func(next http.Handler) http.Handler {
		if authorize != nil {
			next = authorize(next)
		}
		if d.Mode == policy.RequiredMode {
			downstream := next
			next = http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
				security, ok := httpauth.SecurityContextFromContext(q.Context())
				if !ok {
					r.respond(w, q, http.StatusUnauthorized, authn.ErrNoCredentials)
					return
				}
				if err := authn.EvaluateStepUp(security, d.Requirement, r.now()); err != nil {
					r.respond(w, q, httpauth.MapError(err).Status, err)
					return
				}
				downstream.ServeHTTP(w, q)
			})
		}
		if s.request.SessionCookieName != "" {
			next = httpauth.CSRF(s.csrf, r.respond)(next)
		}
		return authenticate(next)
	}, nil
}

type expressionAuthorizer struct {
	checker    *core.AuthorizationChecker
	expression core.PermissionExpression
}

func (a expressionAuthorizer) AuthorizeSecurity(ctx context.Context, security authn.SecurityContext, _ string, target resource.Resource) (authorization.Decision, error) {
	return a.checker.Authorize(ctx, security, target, a.expression)
}
