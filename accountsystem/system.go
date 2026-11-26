package accountsystem

import (
	"context"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	authorization "github.com/watertreestar/authz-sdk/authz"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

// Config is trusted startup configuration. Each system can use different
// credential providers, authentication policies and authorization pipelines.
// Empty Mode defaults to ModeAny, retaining invalid-credential rejection and
// same-identity checks across the configured authenticators.
type Config struct {
	Name           string
	Mode           authn.Mode
	Authenticators []authn.Authenticator
	Authorizer     core.SecurityAuthorizer
	Clock          func() time.Time
}

// System is immutable after construction and implements the existing HTTP/Gin
// AuthenticationManager and core.SecurityAuthorizer interfaces. Providers must
// return canonical subjects from this system; System never rewrites identity.
type System struct {
	name       string
	manager    *authn.Manager
	authorizer core.SecurityAuthorizer
	now        func() time.Time
}

func New(config Config) (*System, error) {
	if !validName(config.Name) {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	if config.Mode == "" {
		config.Mode = authn.ModeAny
	}
	if config.Clock == nil {
		config.Clock = time.Now
	}
	guarded := make([]authn.Authenticator, len(config.Authenticators))
	for i, authenticator := range config.Authenticators {
		if authenticator == nil {
			return nil, sdkerr.ErrInvalidConfiguration
		}
		guarded[i] = scopedAuthenticator{system: config.Name, Authenticator: authenticator}
	}
	manager, err := authn.NewManagerWithOptions(config.Mode, guarded, authn.WithManagerClock(config.Clock))
	if err != nil {
		return nil, err
	}
	return &System{name: config.Name, manager: manager, authorizer: config.Authorizer, now: config.Clock}, nil
}

func (s *System) Name() string {
	if s == nil {
		return ""
	}
	return s.name
}

type scopedAuthenticator struct {
	system string
	authn.Authenticator
}

func (a scopedAuthenticator) Authenticate(ctx context.Context, request authn.AuthRequest) authn.AuthResult {
	result := a.Authenticator.Authenticate(ctx, request)
	if result.Status == authn.AuthAuthenticated || result.SecurityContext.Principal.ID != "" {
		if err := checkPrincipal(a.system, result.SecurityContext.Principal); err != nil {
			// Do not carry another system's identity or persistence effects into
			// this request. The manager emits the final rejected audit event.
			return authn.Rejected(err)
		}
	}
	return result
}

func (s *System) Authenticate(ctx context.Context, request authn.AuthRequest) authn.AuthResult {
	if s == nil || s.manager == nil {
		return authn.Rejected(sdkerr.ErrInvalidConfiguration)
	}
	result := s.manager.Authenticate(ctx, request)
	// The manager's final event reflects the namespace check, even when a
	// credential was cryptographically valid for a different system.
	last := len(result.AuditEvents) - 1
	if last >= 0 {
		result.AuditEvents[last] = result.AuditEvents[last].Clone()
		if result.AuditEvents[last].Details == nil {
			result.AuditEvents[last].Details = map[string]string{}
		}
		result.AuditEvents[last].Details["account_system"] = s.name
	}
	return result
}

// AuthorizeSecurity also checks the system for direct application-service
// calls. Existing credential constraints and data-enforcement decisions are
// passed intact to the configured SecurityAuthorizer.
func (s *System) AuthorizeSecurity(ctx context.Context, security authn.SecurityContext, permission string, target resource.Resource) (authorization.Decision, error) {
	if s == nil || s.manager == nil || s.authorizer == nil {
		return authorization.Decision{Effect: authorization.EffectDeny, Source: "account_system"}, sdkerr.ErrInvalidConfiguration
	}
	if err := checkPrincipal(s.name, security.Principal); err != nil {
		return authorization.Decision{
			Effect: authorization.EffectDeny, Source: "account_system", Reason: err.Error(),
			AuditEvents: []audit.Event{{
				SchemaVersion: audit.SchemaVersion, Category: audit.CategoryAuthorization,
				Action: "authorize", Outcome: audit.OutcomeDenied, Code: sdkerr.CodeOf(err),
				TenantID: security.Principal.TenantID, AppID: target.AppID,
				Permission: permission, Reason: err.Error(), At: s.now(),
				Details: map[string]string{"account_system": s.name},
			}},
		}, nil
	}
	return s.authorizer.AuthorizeSecurity(ctx, security, permission, target)
}
