package restriction

import (
	"context"
	"errors"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	authorization "github.com/watertreestar/authz-sdk/authz"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

// Provider returns current authoritative facts scoped to the exact identity.
// Infrastructure failures must return an error, never an unrestricted state.
type Provider interface {
	LoadRestrictions(context.Context, Subject) (State, error)
}
type ProviderFunc func(context.Context, Subject) (State, error)

func (f ProviderFunc) LoadRestrictions(ctx context.Context, s Subject) (State, error) {
	return f(ctx, s)
}

type Requirement struct {
	Service string
	Level   int
}

type Config struct {
	Base        core.SecurityAuthorizer
	Provider    Provider
	Permissions map[string]Requirement // trusted permission -> business mapping
	Clock       func() time.Time
}

// Authorizer adds restrictions to an existing credential/role/data-scope
// authorizer. It never grants a permission that Base denied. Configure every
// permission of a protected business, including alternate routes/aliases.
type Authorizer struct {
	base        core.SecurityAuthorizer
	provider    Provider
	permissions map[string]Requirement
	now         func() time.Time
}

func NewAuthorizer(c Config) (*Authorizer, error) {
	if c.Base == nil || c.Provider == nil || len(c.Permissions) == 0 {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	permissions := make(map[string]Requirement, len(c.Permissions))
	for p, r := range c.Permissions {
		if !validID(p) || !validID(r.Service) || r.Level <= 0 {
			return nil, sdkerr.ErrInvalidConfiguration
		}
		permissions[p] = r
	}
	if c.Clock == nil {
		c.Clock = time.Now
	}
	return &Authorizer{base: c.Base, provider: c.Provider, permissions: permissions, now: c.Clock}, nil
}

func (a *Authorizer) AuthorizeSecurity(ctx context.Context, security authn.SecurityContext, permission string, target resource.Resource) (authorization.Decision, error) {
	if a == nil {
		return authorization.Deny("restriction_configuration_invalid", "restriction"), sdkerr.ErrInvalidConfiguration
	}
	// The base pipeline trims permission strings. Reject noncanonical input
	// before mapping so whitespace cannot bypass a protected business mapping.
	if !validID(permission) {
		return authorization.Deny("restriction_permission_invalid", "restriction"), sdkerr.ErrInvalidArgument
	}
	// Validate the actor chain before any downstream code can recursively clone
	// it. Delegation cannot hide a restricted actor behind another subject.
	subjects, err := subjectsOf(security.Principal)
	if err != nil {
		return authorization.Deny("restriction_identity_invalid", "restriction"), err
	}
	decision, err := a.base.AuthorizeSecurity(ctx, security, permission, target)
	if err != nil {
		return deny(decision, "authorization_failed"), err
	}
	if !decision.Allowed() {
		return decision, nil
	}
	requirement, protected := a.permissions[permission]
	if !protected {
		return decision, nil
	}
	now := a.now()
	if now.IsZero() || target.TenantID != security.Principal.TenantID || !validID(target.AppID) {
		return deny(decision, "restriction_target_invalid"), ErrInvalid
	}
	for _, subject := range subjects {
		state, err := a.provider.LoadRestrictions(ctx, subject)
		if err != nil {
			return a.denial(decision, security, subject, permission, target, now, "restriction_unavailable", sdkerr.CodeRestrictionUnavailable, 0), errors.Join(ErrUnavailable, err)
		}
		if state.Subject != subject {
			return a.denial(decision, security, subject, permission, target, now, "restriction_state_invalid", sdkerr.CodeRestrictionInvalid, 0), ErrInvalid
		}
		result, err := Check(state, target.AppID, requirement.Service, requirement.Level, now)
		if err != nil {
			return a.denial(decision, security, subject, permission, target, now, "restriction_state_invalid", sdkerr.CodeRestrictionInvalid, state.Version), err
		}
		if result.Restricted {
			return a.denial(decision, security, subject, permission, target, now, "business_restricted", sdkerr.CodeRestrictionDenied, result.Version), ErrDenied
		}
	}
	// Preserve EffectModify, constraints, relationship proof and base audit.
	return decision, nil
}

func subjectsOf(p authn.Principal) ([]Subject, error) {
	var result []Subject
	seen := map[Subject]bool{}
	tenant := p.TenantID
	for current := &p; current != nil; current = current.Actor {
		s, err := SubjectOf(*current)
		if err != nil || s.TenantID != tenant || seen[s] || len(result) >= 16 {
			return nil, ErrInvalid
		}
		seen[s] = true
		result = append(result, s)
	}
	return result, nil
}

func deny(base authorization.Decision, reason string) authorization.Decision {
	d := authorization.Deny(reason, "restriction")
	d.AuditEvents = audit.Clone(base.AuditEvents)
	return d
}

func (a *Authorizer) denial(base authorization.Decision, security authn.SecurityContext, blocked Subject, permission string, target resource.Resource, now time.Time, reason string, code sdkerr.Code, version uint64) authorization.Decision {
	d := deny(base, reason)
	subject, _ := SubjectOf(security.Principal)
	actor := subject
	if security.Principal.Actor != nil {
		actor, _ = SubjectOf(*security.Principal.Actor)
	}
	d.AuditEvents = append(d.AuditEvents, audit.Event{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryAuthorization, Action: "restriction.check", Outcome: audit.OutcomeDenied, Code: code, TenantID: subject.TenantID, AppID: target.AppID, Actor: identity(actor), Subject: identity(subject), Permission: permission, Reason: reason, StateVersion: version, At: now, Details: map[string]string{"service": a.permissions[permission].Service, "restricted_subject": blocked.ID, "restricted_subject_type": string(blocked.Type)}})
	return d
}
