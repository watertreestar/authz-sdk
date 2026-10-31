package authz

import (
	"context"
	"time"

	"authz-sdk/audit"
	"authz-sdk/authn"
	authorization "authz-sdk/authz"
	"authz-sdk/relationship"
	"authz-sdk/sdkerr"
)

var (
	ErrConstraintEnforcementRequired = sdkerr.New(sdkerr.CodeConstraintEnforcementRequired, sdkerr.ClassFailedPrecondition, "authorization constraints require enforcement")
	ErrAuthorizationDenied           = sdkerr.New(sdkerr.CodeAuthorizationDenied, sdkerr.ClassPermissionDenied, "authorization denied")
)

type SubjectType string

const (
	SubjectUser    SubjectType = "user"
	SubjectService SubjectType = "service"
)

type Subject struct {
	Type       SubjectType
	ID         string
	TenantID   string
	Actor      *Subject
	Attributes map[string]string
}

type Resource struct {
	Type       string
	ID         string
	TenantID   string
	ProjectID  string
	AppID      string
	Namespace  string
	Name       string
	Scheme     string
	Attributes map[string]string
}

type Effect = authorization.Effect

type Constraint = authorization.Constraint

const (
	EffectAllow  = authorization.EffectAllow
	EffectDeny   = authorization.EffectDeny
	EffectModify = authorization.EffectModify
)

type Decision struct {
	// Allowed is retained for compatibility. New code should use Effect or IsAllowed.
	Allowed     bool
	Effect      Effect
	Reason      string
	Constraints []Constraint
	Source      string
	// RelationshipProof is the non-secret tuple path returned by a configured
	// relationship checker. Hosts may persist it with the authorization audit.
	RelationshipProof []relationship.Tuple
	AuditEvents       []audit.Event
}

func (d Decision) IsAllowed() bool {
	if d.Effect == "" {
		return d.Allowed
	}
	return d.Effect == EffectAllow || d.Effect == EffectModify
}

// RequiresEnforcement reports whether the host must apply Constraints before
// business data can be accessed. A Modify decision is not an unconditional
// allow decision.
func (d Decision) RequiresEnforcement() bool { return d.Effect == EffectModify }

// Authorizer is implemented by local, cached, or remote authorization backends.
type Authorizer interface {
	Authorize(ctx context.Context, subject Subject, permission string, resource Resource) (Decision, error)
}

// SecurityAuthorizer consumes the complete authentication result and can
// enforce credential and delegation boundaries that are not part of Subject.
type SecurityAuthorizer interface {
	AuthorizeSecurity(ctx context.Context, security authn.SecurityContext, permission string, resource Resource) (Decision, error)
}

// DelegationAccessValidator validates the active grant behind a RunAs context.
// Implementations receive snapshots from the host and must not perform writes.
type DelegationAccessValidator interface {
	ValidateDelegationAccess(ctx context.Context, delegationID string, actor, subject Subject, permission string, resource Resource) error
}

type DelegationMode string

const (
	DelegationModeRestricted    DelegationMode = "restricted"
	DelegationModeImpersonation DelegationMode = "impersonation"
)

// DelegationAccess describes the authorization and step-up requirements of a
// validated grant. It contains no persistence or secret material.
type DelegationAccess struct {
	Mode                     DelegationMode
	ActorPermission          string
	MinimumAssurance         int
	MaximumAuthenticationAge time.Duration
}

// DelegationAccessEvaluator is the mode-aware form of delegation validation.
// Legacy validators are treated as restricted delegation.
type DelegationAccessEvaluator interface {
	EvaluateDelegationAccess(ctx context.Context, delegationID string, actor, subject Subject, permission string, resource Resource) (DelegationAccess, error)
}

// ConstraintApplier is a host-side boundary: SDK decisions describe restrictions,
// while business adapters apply them to queries or response shaping.
type ConstraintApplier interface {
	ApplyConstraints(ctx context.Context, resource Resource, constraints []Constraint) (Resource, error)
}

// TokenVerifier authenticates an access token and returns its normalized identity.
// Implementations may verify JWTs locally or call an authorization server.
type TokenVerifier interface {
	VerifyToken(ctx context.Context, rawToken, expectedAudience string) (TokenIdentity, error)
}
