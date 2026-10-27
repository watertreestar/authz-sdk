package authn

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"authz-sdk/audit"
	"authz-sdk/sdkerr"
)

// Authenticator authenticates one credential family.
type Authenticator interface {
	Name() string
	Method() AuthMethod
	Authenticate(ctx context.Context, req AuthRequest) AuthResult
}

type Mode string

const (
	ModeFirst Mode = "first"
	ModeAny   Mode = "any"
	ModeAll   Mode = "all"
)

// Manager applies credential-conflict and anti-downgrade rules across authenticators.
type Manager struct {
	mode           Mode
	authenticators []Authenticator
	now            func() time.Time
}

type ManagerOption func(*Manager)

func WithManagerClock(now func() time.Time) ManagerOption {
	return func(manager *Manager) {
		if now != nil {
			manager.now = now
		}
	}
}

func NewManager(mode Mode, authenticators ...Authenticator) (*Manager, error) {
	return NewManagerWithOptions(mode, authenticators)
}

func NewManagerWithOptions(mode Mode, authenticators []Authenticator, options ...ManagerOption) (*Manager, error) {
	switch mode {
	case ModeFirst, ModeAny, ModeAll:
	default:
		return nil, fmt.Errorf("%w: unsupported authentication mode %q", sdkerr.ErrInvalidConfiguration, mode)
	}
	if len(authenticators) == 0 {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	for i, authenticator := range authenticators {
		if authenticator == nil {
			return nil, fmt.Errorf("%w: authenticator %d is nil", sdkerr.ErrInvalidConfiguration, i)
		}
	}
	manager := &Manager{mode: mode, authenticators: append([]Authenticator(nil), authenticators...), now: time.Now}
	for _, option := range options {
		if option != nil {
			option(manager)
		}
	}
	return manager, nil
}

func (m *Manager) Authenticate(ctx context.Context, req AuthRequest) AuthResult {
	mode := m.mode
	authenticators := m.authenticators
	if req.ApplicationPolicy != nil {
		policy := req.ApplicationPolicy.Clone()
		if err := validateApplicationPolicy(policy); err != nil || policy.Status != ApplicationPolicyActive ||
			policy.TenantID != req.TenantID || policy.AppID != req.AppID {
			result := Rejected(ErrInvalidApplicationPolicy)
			result.AuditEvents = []audit.Event{authenticationAudit(req, result, m.now())}
			return result
		}
		configured := make(map[AuthMethod]AuthMethodPolicy, len(policy.Methods))
		for _, method := range policy.Methods {
			configured[method.Method] = method
		}
		registered := make(map[AuthMethod]bool, len(m.authenticators))
		for _, authenticator := range m.authenticators {
			registered[authenticator.Method()] = true
		}
		for _, method := range policy.Methods {
			if method.Enabled && !registered[method.Method] {
				result := Rejected(fmt.Errorf("%w: authenticator for %s is not registered", ErrInvalidApplicationPolicy, method.Method))
				result.AuditEvents = []audit.Event{authenticationAudit(req, result, m.now())}
				return result
			}
		}
		for _, credential := range req.Credentials {
			method := methodForCredential(credential.Kind)
			if method == "" {
				continue
			}
			entry, exists := configured[method]
			if !exists || !entry.Enabled {
				result := Rejected(fmt.Errorf("%w: %s", ErrMethodDisabled, method))
				result.AuditEvents = []audit.Event{authenticationAudit(req, result, m.now())}
				return result
			}
		}
		authenticators = append([]Authenticator(nil), m.authenticators...)
		authenticators = slices.DeleteFunc(authenticators, func(a Authenticator) bool { entry, ok := configured[a.Method()]; return !ok || !entry.Enabled })
		sort.SliceStable(authenticators, func(i, j int) bool {
			return configured[authenticators[i].Method()].Priority < configured[authenticators[j].Method()].Priority
		})
		if len(authenticators) == 0 {
			result := Rejected(ErrNoCredentials)
			result.AuditEvents = []audit.Event{authenticationAudit(req, result, m.now())}
			return result
		}
		mode = policy.Mode
	}
	result := m.authenticate(ctx, req, mode, authenticators)
	if result.Status == AuthAuthenticated && req.ApplicationPolicy != nil {
		if err := evaluateApplicationPolicy(result.SecurityContext, *req.ApplicationPolicy, m.now()); err != nil {
			result = RejectedContext(err, result.SecurityContext)
		}
	}
	result.AuditEvents = append(result.AuditEvents, authenticationAudit(req, result, m.now()))
	return result
}

func (m *Manager) authenticate(ctx context.Context, req AuthRequest, mode Mode, authenticators []Authenticator) AuthResult {
	copy := &Manager{mode: mode, authenticators: authenticators, now: m.now}
	switch mode {
	case ModeFirst:
		return copy.authenticateFirst(ctx, req)
	case ModeAny:
		return copy.authenticateAny(ctx, req)
	case ModeAll:
		return copy.authenticateAll(ctx, req)
	default:
		return Rejected(fmt.Errorf("%w: unsupported authentication mode %q", ErrAuthenticationUnavailable, mode))
	}
}

func evaluateApplicationPolicy(context SecurityContext, policy ApplicationAuthPolicy, now time.Time) error {
	configured := make(map[AuthMethod]AuthMethodPolicy, len(policy.Methods))
	for _, method := range policy.Methods {
		configured[method.Method] = method
	}
	for _, evidence := range context.Credential.Evidence {
		method, ok := configured[evidence.Method]
		if !ok || !method.Enabled {
			return fmt.Errorf("%w: method %s is not enabled", ErrMethodDisabled, evidence.Method)
		}
		if method.Provider != "" && !strings.EqualFold(strings.TrimSpace(evidence.Provider), strings.TrimSpace(method.Provider)) {
			return fmt.Errorf("%w: trusted provider evidence for %s is missing", ErrStepUpRequired, method.Method)
		}
		if evidence.Assurance < method.MinimumAssurance {
			return fmt.Errorf("%w: method %s assurance is insufficient", ErrStepUpRequired, method.Method)
		}
		if method.MaximumAge > 0 && (evidence.AuthenticatedAt.IsZero() || evidence.AuthenticatedAt.After(now) || now.Sub(evidence.AuthenticatedAt) > method.MaximumAge) {
			return fmt.Errorf("%w: method %s evidence is stale", ErrStepUpRequired, method.Method)
		}
	}
	for _, required := range policy.Methods {
		if !required.Required {
			continue
		}
		found := false
		for _, evidence := range context.Credential.Evidence {
			if evidence.Method != required.Method || evidence.Assurance < required.MinimumAssurance {
				continue
			}
			if required.MaximumAge > 0 && (evidence.AuthenticatedAt.IsZero() || evidence.AuthenticatedAt.After(now) || now.Sub(evidence.AuthenticatedAt) > required.MaximumAge) {
				continue
			}
			found = true
			break
		}
		if !found {
			return fmt.Errorf("%w: method %s requirement not met", ErrStepUpRequired, required.Method)
		}
	}
	return nil
}

func (m *Manager) authenticateFirst(ctx context.Context, req AuthRequest) AuthResult {
	for _, authenticator := range m.authenticators {
		result := normalizeResult(authenticator, authenticator.Authenticate(ctx, req))
		switch result.Status {
		case AuthNotApplicable:
			continue
		case AuthRejected:
			return result
		case AuthAuthenticated:
			return validateResult(req, result, true, m.now())
		default:
			return Rejected(fmt.Errorf("%w: %s returned invalid authentication status", ErrAuthenticationUnavailable, authenticator.Name()))
		}
	}
	return Rejected(ErrNoCredentials)
}

func (m *Manager) authenticateAny(ctx context.Context, req AuthRequest) AuthResult {
	var merged *AuthResult
	for _, authenticator := range m.authenticators {
		result := normalizeResult(authenticator, authenticator.Authenticate(ctx, req))
		switch result.Status {
		case AuthNotApplicable:
			continue
		case AuthRejected:
			// A credential was present but invalid. Never downgrade to another method.
			return result
		case AuthAuthenticated:
			validated := validateResult(req, result, false, m.now())
			if validated.Status == AuthRejected {
				return validated
			}
			if merged == nil {
				copy := validated
				merged = &copy
				continue
			}
			if err := mergeAuthenticated(merged, validated); err != nil {
				return Rejected(err)
			}
		default:
			return Rejected(fmt.Errorf("%w: %s returned invalid authentication status", ErrAuthenticationUnavailable, authenticator.Name()))
		}
	}
	if merged == nil {
		return Rejected(ErrNoCredentials)
	}
	return validateResult(req, *merged, true, m.now())
}

func (m *Manager) authenticateAll(ctx context.Context, req AuthRequest) AuthResult {
	var merged *AuthResult
	for _, authenticator := range m.authenticators {
		result := normalizeResult(authenticator, authenticator.Authenticate(ctx, req))
		if result.Status == AuthNotApplicable {
			return Rejected(fmt.Errorf("%w: %s", ErrNoCredentials, authenticator.Name()))
		}
		if result.Status == AuthRejected {
			return result
		}
		if result.Status != AuthAuthenticated {
			return Rejected(fmt.Errorf("%w: %s returned invalid authentication status", ErrAuthenticationUnavailable, authenticator.Name()))
		}
		validated := validateResult(req, result, false, m.now())
		if validated.Status == AuthRejected {
			return validated
		}
		if merged == nil {
			copy := validated
			merged = &copy
			continue
		}
		if err := mergeAuthenticated(merged, validated); err != nil {
			return Rejected(err)
		}
	}
	if merged == nil {
		return Rejected(ErrNoCredentials)
	}
	return validateResult(req, *merged, true, m.now())
}

func normalizeResult(authenticator Authenticator, result AuthResult) AuthResult {
	if result.Method == "" {
		result.Method = authenticator.Method()
	}
	if result.Status == AuthRejected && result.Err == nil {
		result.Err = ErrInvalidCredentials
	}
	if result.Status == AuthAuthenticated {
		result.SecurityContext = normalizeSecurityContext(result.SecurityContext, result.Principal, result.Method, result.Assurance)
		result.Principal = result.SecurityContext.Principal.Clone()
		result.Assurance = result.SecurityContext.EffectiveAssurance()
	}
	return result
}

func validateResult(req AuthRequest, result AuthResult, enforceAssurance bool, now time.Time) AuthResult {
	principal := result.Principal
	if principal.Type != PrincipalUser && principal.Type != PrincipalService {
		return Rejected(fmt.Errorf("%w: %q", ErrUnsupportedPrincipal, principal.Type))
	}
	if principal.ID == "" {
		return Rejected(fmt.Errorf("%w: principal id is required", ErrInvalidCredentials))
	}
	if req.TenantID != "" && principal.TenantID != req.TenantID {
		return Rejected(fmt.Errorf("%w: expected %q, got %q", ErrTenantBoundary, req.TenantID, principal.TenantID))
	}
	assurance := result.Assurance
	if principal.Assurance > assurance {
		assurance = principal.Assurance
	}
	result.Assurance = assurance
	result.Principal.Assurance = assurance
	result.SecurityContext = normalizeSecurityContext(result.SecurityContext, result.Principal, result.Method, assurance)
	result.SecurityContext.Principal = result.Principal.Clone()
	if enforceAssurance {
		requirement := StepUpRequirement{
			MinimumAssurance: req.RequiredAssurance,
			MaximumAge:       req.MaximumAuthenticationAge,
			RequiredMethods:  append([]AuthMethod(nil), req.RequiredMethods...),
		}
		if err := EvaluateStepUp(result.SecurityContext, requirement, now); err != nil {
			return RejectedContext(err, result.SecurityContext)
		}
	}
	return result
}

func mergeAuthenticated(target *AuthResult, incoming AuthResult) error {
	if !target.Principal.SameIdentity(incoming.Principal) {
		return fmt.Errorf("%w: %s/%s and %s/%s", ErrCredentialConflict,
			target.Principal.Type, target.Principal.ID,
			incoming.Principal.Type, incoming.Principal.ID)
	}
	if !sameActor(target.Principal.Actor, incoming.Principal.Actor) {
		return fmt.Errorf("%w: actor mismatch", ErrCredentialConflict)
	}
	for _, method := range incoming.Principal.Methods {
		target.Principal.Methods = appendMethod(target.Principal.Methods, method)
	}
	target.Principal.Methods = appendMethod(target.Principal.Methods, incoming.Method)
	if incoming.Assurance > target.Assurance {
		target.Assurance = incoming.Assurance
	}
	if incoming.Principal.Assurance > target.Principal.Assurance {
		target.Principal.Assurance = incoming.Principal.Assurance
	}
	target.SecurityContext = mergeSecurityContexts(target.SecurityContext, incoming.SecurityContext)
	target.Principal = target.SecurityContext.Principal.Clone()
	target.Assurance = target.SecurityContext.EffectiveAssurance()
	return nil
}

func sameActor(left, right *Principal) bool {
	if left == nil || right == nil {
		return left == right
	}
	if !left.SameIdentity(*right) {
		return false
	}
	return sameActor(left.Actor, right.Actor)
}
