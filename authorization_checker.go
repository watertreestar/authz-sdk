package authz

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	authorization "github.com/watertreestar/authz-sdk/authz"
	"github.com/watertreestar/authz-sdk/relationship"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

const (
	MaxAuthorizationNodes = 256
	MaxAuthorizationDepth = 16
	MaxAuthorizationBatch = 100
)

// PermissionExpression has exactly one form: a permission, nonempty All, or
// nonempty Any. Every branch uses the same principal and resource. Expressions
// and alternative permissions are trusted business policy, not client input.
type PermissionExpression struct {
	Permission string
	All        []PermissionExpression
	Any        []PermissionExpression
}

func PermissionCheck(permission string) PermissionExpression {
	return PermissionExpression{Permission: permission}
}
func AllOf(expressions ...PermissionExpression) PermissionExpression {
	return PermissionExpression{All: append([]PermissionExpression(nil), expressions...)}
}
func AnyOf(expressions ...PermissionExpression) PermissionExpression {
	return PermissionExpression{Any: append([]PermissionExpression(nil), expressions...)}
}

// Validate checks a trusted expression at registration time using the same
// structural and size limits as authorization at request time.
func (e PermissionExpression) Validate() error {
	budget := MaxAuthorizationNodes
	return validateExpression(e, 1, &budget)
}

type AuthorizationCheckerConfig struct {
	Authorizer  SecurityAuthorizer
	Constraints *authorization.ConstraintRegistry
}

// AuthorizationChecker composes the complete SecurityAuthorizer pipeline. It
// does not replace credential, tenant, delegation, restriction or safe checks.
type AuthorizationChecker struct {
	authorizer  SecurityAuthorizer
	constraints *authorization.ConstraintRegistry
}

func NewAuthorizationChecker(c AuthorizationCheckerConfig) (*AuthorizationChecker, error) {
	if c.Authorizer == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	return &AuthorizationChecker{authorizer: c.Authorizer, constraints: c.Constraints}, nil
}

// Authorize evaluates a bounded expression. All intersects constraints; Any
// chooses the FIRST allowed branch and retains that branch's restrictions.
// Any continues only after Deny with nil error; errors always fail closed.
func (c *AuthorizationChecker) Authorize(ctx context.Context, security authn.SecurityContext, target resource.Resource, expression PermissionExpression) (authorization.Decision, error) {
	if c == nil || c.authorizer == nil {
		return checkerDeny("invalid_configuration", nil), sdkerr.ErrInvalidConfiguration
	}
	budget := MaxAuthorizationNodes
	if ctx == nil || target.Validate() != nil || validateExpression(expression, 1, &budget) != nil || !validCheckerPrincipal(security.Principal) {
		return checkerDeny("invalid_query", nil), sdkerr.ErrInvalidArgument
	}
	return c.evaluate(ctx, security, target, expression)
}

func (c *AuthorizationChecker) AuthorizeAll(ctx context.Context, security authn.SecurityContext, target resource.Resource, permissions ...string) (authorization.Decision, error) {
	return c.Authorize(ctx, security, target, permissionGroup(permissions, true))
}
func (c *AuthorizationChecker) AuthorizeAny(ctx context.Context, security authn.SecurityContext, target resource.Resource, permissions ...string) (authorization.Decision, error) {
	return c.Authorize(ctx, security, target, permissionGroup(permissions, false))
}

// AuthorizeSecurity lets the checker participate in existing middleware when
// only one permission is needed; combined calls use Authorize/All/Any directly.
func (c *AuthorizationChecker) AuthorizeSecurity(ctx context.Context, s authn.SecurityContext, p string, r resource.Resource) (authorization.Decision, error) {
	return c.Authorize(ctx, s, r, PermissionCheck(p))
}

type AuthorizationQuery struct {
	ID         string // unique host-selected correlation key, e.g. a menu item ID
	Resource   resource.Resource
	Expression PermissionExpression
}
type AuthorizationResult struct {
	ID       string
	Decision authorization.Decision
	Err      error // host maps to a transport error; never serialize internal error text blindly
}

func (r AuthorizationResult) Allowed() bool { return r.Err == nil && r.Decision.Allowed() }

type AuthorizationBatch struct{ Results []AuthorizationResult }

// AllAllowed includes conditional (Modify) decisions. It does not mean their
// per-resource constraints have been enforced by a host repository.
func (b AuthorizationBatch) AllAllowed() bool {
	if len(b.Results) == 0 {
		return false
	}
	for _, r := range b.Results {
		if !r.Allowed() {
			return false
		}
	}
	return true
}

// AuthorizeBatch prevalidates the ENTIRE batch and preserves order/IDs. Backend
// errors are retained per item and joined in the returned error. A Deny is an
// ordinary result. No combined constraint is created across different resources.
// Reads are sequential and uncached; this is not an atomic authorization snapshot.
func (c *AuthorizationChecker) AuthorizeBatch(ctx context.Context, security authn.SecurityContext, queries []AuthorizationQuery) (AuthorizationBatch, error) {
	if c == nil || c.authorizer == nil {
		return AuthorizationBatch{}, sdkerr.ErrInvalidConfiguration
	}
	if ctx == nil || len(queries) == 0 || len(queries) > MaxAuthorizationBatch || !validCheckerPrincipal(security.Principal) {
		return AuthorizationBatch{}, sdkerr.ErrInvalidArgument
	}
	budget := MaxAuthorizationNodes
	seen := map[string]bool{}
	for _, q := range queries {
		if !checkerID(q.ID) || seen[q.ID] || q.Resource.Validate() != nil || validateExpression(q.Expression, 1, &budget) != nil {
			return AuthorizationBatch{}, sdkerr.ErrInvalidArgument
		}
		seen[q.ID] = true
	}
	result := AuthorizationBatch{Results: make([]AuthorizationResult, 0, len(queries))}
	var failures []error
	for _, q := range queries {
		if err := ctx.Err(); err != nil {
			return AuthorizationBatch{}, err
		}
		d, err := c.evaluate(ctx, security, q.Resource, q.Expression)
		if ctx.Err() != nil {
			return AuthorizationBatch{}, ctx.Err()
		}
		result.Results = append(result.Results, AuthorizationResult{ID: q.ID, Decision: d, Err: err})
		if err != nil {
			failures = append(failures, fmt.Errorf("authorization item %s: %w", q.ID, err))
		}
	}
	return result, errors.Join(failures...)
}

func (c *AuthorizationChecker) evaluate(ctx context.Context, s authn.SecurityContext, r resource.Resource, e PermissionExpression) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return checkerDeny("cancelled", nil), err
	}
	if e.Permission != "" {
		target := r
		target.Attributes = maps.Clone(r.Attributes)
		d, err := c.authorizer.AuthorizeSecurity(ctx, s.Clone(), e.Permission, target)
		if ctx.Err() != nil {
			return checkerDeny("cancelled", d.AuditEvents), ctx.Err()
		}
		if err != nil {
			return checkerDeny("authorization_error", d.AuditEvents), err
		}
		return c.validateDecision(d)
	}
	children := e.All
	all := len(children) > 0
	if !all {
		children = e.Any
	}
	combined := authorization.Allow("all requirements allowed", "combination.all")
	var events []audit.Event
	for _, child := range children {
		d, err := c.evaluate(ctx, s, r, child)
		events = append(events, audit.Clone(d.AuditEvents)...)
		if err != nil {
			return checkerDeny("authorization_error", events), err
		}
		if !d.Allowed() {
			if all {
				return checkerDeny("requirement_denied", events), nil
			}
			continue
		}
		if !all {
			d.AuditEvents = events
			return d, nil
		}
		constraints, err := authorization.MergeConstraintsWithRegistry(c.constraints, combined.Constraints, d.Constraints)
		if err != nil {
			return checkerDeny("constraint_conflict", events), err
		}
		combined.Constraints = constraints
		combined.RelationshipProof = append(combined.RelationshipProof, d.RelationshipProof...)
		if len(constraints) > 0 {
			combined.Effect = authorization.EffectModify
		}
	}
	if !all {
		return checkerDeny("no_alternative_allowed", events), nil
	}
	combined.AuditEvents = events
	return c.validateDecision(combined)
}

func (c *AuthorizationChecker) validateDecision(d authorization.Decision) (authorization.Decision, error) {
	d.AuditEvents = audit.Clone(d.AuditEvents)
	d.RelationshipProof = append([]relationship.Tuple(nil), d.RelationshipProof...)
	switch d.Effect {
	case authorization.EffectDeny:
		return checkerDeny(d.Reason, d.AuditEvents), nil
	case authorization.EffectAllow:
		if len(d.Constraints) == 0 {
			return d, nil
		}
	case authorization.EffectModify:
		if len(d.Constraints) > 0 {
			plan, err := authorization.BuildEnforcementPlanWithRegistry(c.constraints, d.Constraints)
			if err != nil {
				return checkerDeny("invalid_constraints", d.AuditEvents), err
			}
			if !plan.Empty() {
				constraints, err := authorization.MergeConstraintsWithRegistry(c.constraints, d.Constraints)
				if err == nil {
					d.Constraints = constraints
					return d, nil
				}
				return checkerDeny("invalid_constraints", d.AuditEvents), err
			}
		}
	default:
		return checkerDeny("invalid_decision", d.AuditEvents), sdkerr.ErrInvalidArgument
	}
	return checkerDeny("invalid_constraints", d.AuditEvents), authorization.ErrInvalidConstraint
}

func checkerDeny(reason string, events []audit.Event) authorization.Decision {
	d := authorization.Deny(reason, "combination")
	d.AuditEvents = audit.Clone(events)
	return d
}
func permissionGroup(permissions []string, all bool) PermissionExpression {
	if len(permissions) == 0 || len(permissions) >= MaxAuthorizationNodes {
		return PermissionExpression{}
	}
	children := make([]PermissionExpression, len(permissions))
	for i, p := range permissions {
		children[i] = PermissionCheck(p)
	}
	if all {
		return AllOf(children...)
	}
	return AnyOf(children...)
}
func validateExpression(e PermissionExpression, depth int, budget *int) error {
	*budget--
	if depth > MaxAuthorizationDepth || *budget < 0 {
		return sdkerr.ErrInvalidArgument
	}
	forms := 0
	if e.Permission != "" {
		forms++
	}
	if e.All != nil {
		forms++
	}
	if e.Any != nil {
		forms++
	}
	if forms != 1 {
		return sdkerr.ErrInvalidArgument
	}
	if e.Permission != "" {
		if !checkerID(e.Permission) {
			return sdkerr.ErrInvalidArgument
		}
		return nil
	}
	children := e.All
	if e.Any != nil {
		children = e.Any
	}
	if len(children) == 0 {
		return sdkerr.ErrInvalidArgument
	}
	for _, child := range children {
		if err := validateExpression(child, depth+1, budget); err != nil {
			return err
		}
	}
	return nil
}
func checkerID(s string) bool {
	return s != "" && utf8.ValidString(s) && strings.TrimSpace(s) == s && !strings.ContainsFunc(s, unicode.IsControl)
}
func validCheckerPrincipal(p authn.Principal) bool {
	seen := map[[3]string]bool{}
	for current, depth := &p, 0; current != nil; current, depth = current.Actor, depth+1 {
		key := [3]string{string(current.Type), current.TenantID, current.ID}
		if depth >= 16 || (current.Type != authn.PrincipalUser && current.Type != authn.PrincipalService) || !checkerID(current.ID) || !checkerID(current.TenantID) || seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}
