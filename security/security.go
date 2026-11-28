// Package security assembles account systems and declarative HTTP policies.
// Instances own no storage, server, global identity or credential secrets.
package security

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/accountsystem"
	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/embedded"
	"github.com/watertreestar/authz-sdk/loginflow"
	"github.com/watertreestar/authz-sdk/middleware/httpauth"
	"github.com/watertreestar/authz-sdk/safewindow"
	"github.com/watertreestar/authz-sdk/sdkerr"
	"github.com/watertreestar/authz-sdk/security/policy"
	"github.com/watertreestar/authz-sdk/sharing"
)

func Public() policy.Policy                             { return policy.Public() }
func Optional(system string) policy.Policy              { return policy.Optional(system) }
func Require(system string) policy.Policy               { return policy.Require(system) }
func Embedded(profile, permission string) policy.Policy { return policy.Embedded(profile, permission) }
func Anonymous(profile, permission string) policy.Policy {
	return policy.Anonymous(profile, permission)
}
func Shared(profile, permission string) policy.Policy { return policy.Shared(profile, permission) }

// SystemConfig binds credential extraction and authorization to one account
// namespace. Providers must return canonical principals from System.Principal
// or use accountsystem.SubjectID when provisioning accounts and credentials.
type SystemConfig struct {
	Name           string
	Mode           authn.Mode
	Authenticators []authn.Authenticator
	Authorizer     core.SecurityAuthorizer
	Request        httpauth.RequestConfig
	CSRF           *httpauth.CSRFConfig
	SafeWindows    safewindow.Provider
	Enforcement    core.EnforcementPlanApplier
	// OnAuthenticated is invoked once after authentication succeeds and before
	// CSRF, Step-up, ResourceResolver or the business handler runs. It receives
	// an isolated copy of SecurityContext; if it returns a non-nil context, the
	// SDK re-applies its immutable SecurityContext and audit events onto that
	// context so the callback cannot strip or forge credential boundaries.
	OnAuthenticated func(context.Context, authn.SecurityContext) context.Context
}

// LoginConfig names one app/client lifecycle. Service.AccountSystem must be
// unset: New binds it to the named account system, rejecting unknown names.
type LoginConfig struct {
	Name          string
	AccountSystem string
	Service       loginflow.ServiceConfig
}

type Config struct {
	Systems        []SystemConfig
	Logins         []LoginConfig
	Clock          func() time.Time
	ErrorResponder httpauth.ErrorResponder
	// OnAudit synchronously receives isolated copies of enriched audit events
	// produced during authentication, CSRF, step-up and authorization (for both
	// allowed and rejected outcomes) on account-system routes (RequiredMode and
	// OptionalMode). PublicMode, EmbeddedMode, AnonymousMode and SharedMode
	// routes do not invoke OnAudit (embedded and sharing services emit domain
	// audit events through their own stores). Callbacks MUST NOT perform
	// blocking network IO or mutate the slice; the SDK performs no audit sink
	// persistence.
	OnAudit    func(*http.Request, []audit.Event)
	Embeddings map[string]*embedded.Service
	Shares     map[string]*sharing.Service
}

type system struct {
	account         *accountsystem.System
	request         httpauth.RequestConfig
	csrf            httpauth.CSRFConfig
	checker         *core.AuthorizationChecker
	safe            safewindow.Provider
	enforcement     core.EnforcementPlanApplier
	onAuthenticated func(context.Context, authn.SecurityContext) context.Context
}

// Runtime is immutable after New. Injected providers must support concurrent
// calls and remain authoritative for credential, session and policy changes.
type Runtime struct {
	systems    map[string]system
	logins     map[string]*loginflow.Service
	now        func() time.Time
	respond    httpauth.ErrorResponder
	onAudit    func(*http.Request, []audit.Event)
	embeddings map[string]*embedded.Service
	shares     map[string]*sharing.Service
}

func New(c Config) (*Runtime, error) {
	r := &Runtime{systems: map[string]system{}, logins: map[string]*loginflow.Service{}, now: c.Clock, respond: c.ErrorResponder, onAudit: c.OnAudit}
	r.embeddings = make(map[string]*embedded.Service, len(c.Embeddings))
	for name, service := range c.Embeddings {
		if name == "" || service == nil {
			return nil, sdkerr.ErrInvalidConfiguration
		}
		r.embeddings[name] = service
	}
	r.shares = make(map[string]*sharing.Service, len(c.Shares))
	for name, service := range c.Shares {
		if name == "" || service == nil {
			return nil, sdkerr.ErrInvalidConfiguration
		}
		r.shares[name] = service
	}
	if r.now == nil {
		r.now = time.Now
	}
	if r.respond == nil {
		r.respond = func(w http.ResponseWriter, _ *http.Request, status int, _ error) {
			http.Error(w, http.StatusText(status), status)
		}
	}
	for _, config := range c.Systems {
		if _, exists := r.systems[config.Name]; exists {
			return nil, fmt.Errorf("%w: duplicate account system %q", sdkerr.ErrInvalidConfiguration, config.Name)
		}
		account, err := accountsystem.New(accountsystem.Config{Name: config.Name, Mode: config.Mode, Authenticators: config.Authenticators, Authorizer: config.Authorizer, Clock: r.now})
		if err != nil {
			return nil, fmt.Errorf("account system %q: %w", config.Name, err)
		}
		if err := httpauth.ValidateRequestConfig(config.Request); err != nil {
			return nil, err
		}
		entry := system{account: account, request: cloneRequest(config.Request), safe: config.SafeWindows, enforcement: config.Enforcement, onAuthenticated: config.OnAuthenticated}
		if entry.request.Clock == nil {
			entry.request.Clock = r.now
		}
		if config.Authorizer != nil {
			entry.checker, err = core.NewAuthorizationChecker(core.AuthorizationCheckerConfig{Authorizer: account})
			if err != nil {
				return nil, err
			}
		}
		entry.csrf.SessionCookieName = config.Request.SessionCookieName
		entry.csrf.Clock = r.now
		if config.CSRF != nil {
			entry.csrf = *config.CSRF
			entry.csrf.AllowedOrigins = slices.Clone(config.CSRF.AllowedOrigins)
			if entry.csrf.Clock == nil {
				entry.csrf.Clock = r.now
			}
			if entry.csrf.SessionCookieName == "" {
				entry.csrf.SessionCookieName = config.Request.SessionCookieName
			}
			if entry.csrf.SessionCookieName == "" || entry.csrf.SessionCookieName != config.Request.SessionCookieName {
				return nil, fmt.Errorf("%w: csrf cookie must match authentication cookie", sdkerr.ErrInvalidConfiguration)
			}
		}
		r.systems[config.Name] = entry
	}
	for _, config := range c.Logins {
		entry, ok := r.systems[config.AccountSystem]
		if !ok || config.Name == "" || config.Service.AccountSystem != nil {
			return nil, sdkerr.ErrInvalidConfiguration
		}
		if _, exists := r.logins[config.Name]; exists {
			return nil, sdkerr.ErrInvalidConfiguration
		}
		service := config.Service
		service.AccountSystem = entry.account
		if service.Dependencies.Clock == nil {
			service.Dependencies.Clock = r.now
		}
		login, err := loginflow.NewService(service)
		if err != nil {
			return nil, fmt.Errorf("login service %q: %w", config.Name, err)
		}
		r.logins[config.Name] = login
	}
	return r, nil
}

func (r *Runtime) System(name string) (*accountsystem.System, error) {
	if r != nil {
		if s, ok := r.systems[name]; ok {
			return s.account, nil
		}
	}
	return nil, accountsystem.ErrNotFound
}

func (r *Runtime) Login(name string) (*loginflow.Service, error) {
	if r != nil {
		if s, ok := r.logins[name]; ok {
			return s, nil
		}
	}
	return nil, fmt.Errorf("%w: login service %q", sdkerr.ErrInvalidConfiguration, name)
}

func cloneRequest(c httpauth.RequestConfig) httpauth.RequestConfig {
	c.RequiredMethods = slices.Clone(c.RequiredMethods)
	if c.HMAC != nil {
		h := *c.HMAC
		c.HMAC = &h
	}
	return c
}
