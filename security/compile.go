package security

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/audit"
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
	emitAudit := func(q *http.Request) {
		if r.onAudit == nil {
			return
		}
		if events, hasAudit := httpauth.AuditEventsFromContext(q.Context()); hasAudit && len(events) > 0 {
			r.onAudit(q, audit.Clone(events))
		}
	}
	respond := func(w http.ResponseWriter, q *http.Request, status int, err error) {
		emitAudit(q)
		r.respond(w, q, status, err)
	}
	authReq := s.request
	if authReq.Clock == nil {
		authReq.Clock = r.now
	}
	authenticate := httpauth.Authentication(s.account, authReq, respond)
	if d.Mode == policy.OptionalMode {
		authenticate = httpauth.OptionalAuthentication(s.account, authReq, respond)
	}
	var authorize func(http.Handler) http.Handler
	if d.Expression != nil {
		if s.checker == nil {
			return nil, fmt.Errorf("%w: route needs an authorizer", sdkerr.ErrInvalidConfiguration)
		}
		var gate core.SecurityAuthorizer = expressionAuthorizer{checker: s.checker, expression: *d.Expression, system: d.AccountSystem, now: r.now}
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
		authorize = httpauth.RequireSecurityWithConfig(httpauth.RequireSecurityConfig{
			Authorizer:  gate,
			Permission:  "route",
			Resolve:     d.Resolve,
			Requirement: authn.StepUpRequirement{},
			Applier:     applier,
			Clock:       r.now,
			Responder:   respond,
		})
	}
	return func(next http.Handler) http.Handler {
		business := next
		next = http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			emitAudit(q)
			business.ServeHTTP(w, q)
		})
		if authorize != nil {
			next = authorize(next)
		}
		if d.Mode == policy.RequiredMode {
			downstream := next
			next = http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
				security, ok := httpauth.SecurityContextFromContext(q.Context())
				if !ok {
					respond(w, q, http.StatusUnauthorized, authn.ErrNoCredentials)
					return
				}
				evaluatedAt := r.now()
				if err := authn.EvaluateStepUp(security, d.Requirement, evaluatedAt); err != nil {
					event := audit.Event{
						SchemaVersion: audit.SchemaVersion,
						Category:      audit.CategoryAuthentication,
						Action:        "step_up.evaluate",
						Outcome:       audit.OutcomeDenied,
						Code:          sdkerr.CodeOf(err),
						TenantID:      security.Principal.TenantID,
						AppID:         security.Credential.AppID,
						Subject:       audit.Identity{Type: string(security.Principal.Type), ID: security.Principal.ID, TenantID: security.Principal.TenantID},
						SessionID:     security.Credential.SessionID,
						CredentialID:  security.Credential.TokenID,
						Assurance:     security.EffectiveAssurance(),
						Reason:        err.Error(),
						At:            evaluatedAt,
					}
					existing, _ := httpauth.AuditEventsFromContext(q.Context())
					q = q.WithContext(httpauth.WithAuditEvents(q.Context(), append(existing, httpauth.EnrichAuditEvents(q, []audit.Event{event})...)))
					respond(w, q, httpauth.MapError(err).Status, err)
					return
				}
				downstream.ServeHTTP(w, q)
			})
		}
		if s.request.SessionCookieName != "" {
			next = httpauth.CSRF(s.csrf, respond)(next)
		}
		if s.onAuthenticated != nil {
			downstream := next
			next = http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
				if sec, ok := httpauth.SecurityContextFromContext(q.Context()); ok {
					if updated := s.onAuthenticated(q.Context(), sec.Clone()); updated != nil {
						if events, hasAudit := httpauth.AuditEventsFromContext(q.Context()); hasAudit {
							updated = httpauth.WithAuditEvents(updated, events)
						}
						// Always re-apply the immutable SDK SecurityContext so the
						// callback cannot strip or forge credential boundaries.
						updated = httpauth.WithSecurityContext(updated, sec)
						q = q.WithContext(updated)
					}
				}
				downstream.ServeHTTP(w, q)
			})
		}
		return authenticate(next)
	}, nil
}

type expressionAuthorizer struct {
	checker    *core.AuthorizationChecker
	expression core.PermissionExpression
	system     string
	now        func() time.Time
}

func (a expressionAuthorizer) AuthorizeSecurity(ctx context.Context, security authn.SecurityContext, _ string, target resource.Resource) (authorization.Decision, error) {
	decision, err := a.checker.Authorize(ctx, security, target, a.expression)
	if len(decision.AuditEvents) == 0 {
		outcome := audit.OutcomeDenied
		code := sdkerr.CodeOf(core.ErrAuthorizationDenied)
		reason := decision.Reason
		if err != nil {
			outcome = audit.OutcomeFailure
			code = sdkerr.CodeOf(err)
			if reason == "" {
				reason = err.Error()
			}
		} else if decision.Allowed() {
			outcome = audit.OutcomeSuccess
			code = ""
		}
		decision.AuditEvents = []audit.Event{{
			SchemaVersion: audit.SchemaVersion,
			Category:      audit.CategoryAuthorization,
			Action:        "authorize",
			Outcome:       outcome,
			Code:          code,
			TenantID:      security.Principal.TenantID,
			AppID:         target.AppID,
			Subject:       audit.Identity{Type: string(security.Principal.Type), ID: security.Principal.ID, TenantID: security.Principal.TenantID},
			Resource:      audit.Resource{Type: target.Kind, ID: target.ID, TenantID: target.TenantID, ProjectID: target.ProjectID, AppID: target.AppID},
			CredentialID:  security.Credential.TokenID,
			SessionID:     security.Credential.SessionID,
			DelegationID:  security.Credential.DelegationID,
			Permission:    formatPermissionExpression(a.expression),
			Assurance:     security.EffectiveAssurance(),
			Reason:        reason,
			At:            a.now(),
			Details:       map[string]string{"account_system": a.system},
		}}
	}
	return decision, err
}

func formatPermissionExpression(e core.PermissionExpression) string {
	if e.Permission != "" {
		return e.Permission
	}
	if len(e.All) > 0 {
		parts := make([]string, len(e.All))
		for i, child := range e.All {
			parts[i] = formatPermissionExpression(child)
		}
		return "all(" + strings.Join(parts, ",") + ")"
	}
	if len(e.Any) > 0 {
		parts := make([]string, len(e.Any))
		for i, child := range e.Any {
			parts[i] = formatPermissionExpression(child)
		}
		return "any(" + strings.Join(parts, ",") + ")"
	}
	return ""
}
