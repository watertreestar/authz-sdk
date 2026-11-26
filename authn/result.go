package authn

import (
	"time"

	"github.com/watertreestar/authz-sdk/audit"
)

// AuthStatus distinguishes absence, successful authentication, and rejected credentials.
type AuthStatus uint8

const (
	AuthNotApplicable AuthStatus = iota
	AuthAuthenticated
	AuthRejected
)

// Credential is a credential extracted from a request.
type Credential struct {
	Kind       string
	Value      string
	Attributes map[string]string
}

// AuthRequest is transport-neutral authentication input.
type AuthRequest struct {
	Credentials              []Credential
	ExpectedAudience         string
	TenantID                 string
	AppID                    string
	RequiredAssurance        int
	MaximumAuthenticationAge time.Duration
	RequiredMethods          []AuthMethod
	ApplicationPolicy        *ApplicationAuthPolicy
	Attributes               map[string]any
}

// AuthResult is returned by an Authenticator or AuthManager.
type AuthResult struct {
	Status          AuthStatus
	SecurityContext SecurityContext
	AuditEvents     []audit.Event
	Err             error
}

func NotApplicable() AuthResult {
	return AuthResult{Status: AuthNotApplicable}
}

// AuthenticatedContext returns a successful result without dropping
// credential constraints needed by authorization.
func AuthenticatedContext(context SecurityContext) AuthResult {
	context = normalizeSecurityContext(context)
	return AuthResult{
		Status:          AuthAuthenticated,
		SecurityContext: context,
	}
}

func Rejected(err error) AuthResult {
	return AuthResult{Status: AuthRejected, Err: err}
}

// RejectedContext preserves pure state-machine effects even when the request
// is rejected and the host may need to commit a cleanup action.
func RejectedContext(err error, context SecurityContext) AuthResult {
	return AuthResult{Status: AuthRejected, SecurityContext: context.Clone(), Err: err}
}
