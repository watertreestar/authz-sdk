package authz

import (
	"context"

	"authz-sdk/authn"
	authorization "authz-sdk/authz"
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
}

func (d Decision) IsAllowed() bool {
	if d.Effect == "" {
		return d.Allowed
	}
	return d.Effect == EffectAllow || d.Effect == EffectModify
}

// Authorizer is implemented by local, cached, or remote authorization backends.
type Authorizer interface {
	Authorize(ctx context.Context, subject Subject, permission string, resource Resource) (Decision, error)
}

// SecurityAuthorizer consumes the complete authentication result and can
// enforce credential and delegation boundaries that are not part of Subject.
type SecurityAuthorizer interface {
	AuthorizeSecurity(ctx context.Context, security authn.SecurityContext, permission string, resource Resource) (Decision, error)
}

// TokenVerifier authenticates an access token and returns its normalized identity.
// Implementations may verify JWTs locally or call an authorization server.
type TokenVerifier interface {
	VerifyToken(ctx context.Context, rawToken, expectedAudience string) (TokenIdentity, error)
}
