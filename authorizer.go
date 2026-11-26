package authz

import (
	"context"
	"github.com/watertreestar/authz-sdk/authn"
	resourcecore "github.com/watertreestar/authz-sdk/resource"
	"time"

	authorization "github.com/watertreestar/authz-sdk/authz"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

var (
	ErrConstraintEnforcementRequired = sdkerr.New(sdkerr.CodeConstraintEnforcementRequired, sdkerr.ClassFailedPrecondition, "authorization constraints require enforcement")
	ErrAuthorizationDenied           = sdkerr.New(sdkerr.CodeAuthorizationDenied, sdkerr.ClassPermissionDenied, "authorization denied")
)

// Authorizer is implemented by local, cached, or remote authorization backends.
type Authorizer interface {
	Authorize(ctx context.Context, subject authn.Principal, permission string, resource resourcecore.Resource) (authorization.Decision, error)
}

// SecurityAuthorizer consumes the complete authentication result and can
// enforce credential and delegation boundaries that are not part of Subject.
type SecurityAuthorizer interface {
	AuthorizeSecurity(ctx context.Context, security authn.SecurityContext, permission string, resource resourcecore.Resource) (authorization.Decision, error)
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
type DelegationAccessEvaluator interface {
	EvaluateDelegationAccess(ctx context.Context, delegationID string, actor, subject authn.Principal, permission string, resource resourcecore.Resource) (DelegationAccess, error)
}

// ConstraintApplier is a host-side boundary: SDK decisions describe restrictions,
// while business adapters apply them to queries or response shaping.
type ConstraintApplier interface {
	ApplyConstraints(ctx context.Context, resource resourcecore.Resource, constraints []authorization.Constraint) (resourcecore.Resource, error)
}

// EnforcementPlanApplier is the preferred host boundary for EffectModify.
// Implementations must enforce every populated plan field and fail closed for
// unsupported extension constraints.
type EnforcementPlanApplier interface {
	ApplyEnforcementPlan(ctx context.Context, resource resourcecore.Resource, plan authorization.EnforcementPlan) (resourcecore.Resource, error)
}

// TokenVerifier authenticates an access token and returns its normalized identity.
// Implementations may verify JWTs locally or call an authorization server.
type TokenVerifier interface {
	VerifyToken(ctx context.Context, rawToken, expectedAudience string) (TokenIdentity, error)
}
