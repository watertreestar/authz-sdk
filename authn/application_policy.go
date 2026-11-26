package authn

import (
	"sort"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

type ApplicationPolicyStatus string

const (
	ApplicationPolicyActive    ApplicationPolicyStatus = "active"
	ApplicationPolicySuspended ApplicationPolicyStatus = "suspended"
)

var (
	ErrInvalidApplicationPolicy = sdkerr.New(sdkerr.CodeAuthInvalidPolicy, sdkerr.ClassInvalidArgument, "invalid application authentication policy")
	ErrApplicationPolicyMissing = sdkerr.New(sdkerr.CodeAuthPolicyNotFound, sdkerr.ClassNotFound, "application authentication policy not found")
)

type AuthMethodPolicy struct {
	Method           AuthMethod    `json:"method"`
	Enabled          bool          `json:"enabled"`
	Priority         int           `json:"priority,omitempty"`
	Required         bool          `json:"required,omitempty"`
	Provider         string        `json:"provider,omitempty"`
	MinimumAssurance int           `json:"minimum_assurance,omitempty"`
	MaximumAge       time.Duration `json:"maximum_age,omitempty"`
}

// ApplicationAuthPolicy is a pure configuration snapshot. The host owns its storage.
type ApplicationAuthPolicy struct {
	TenantID  string                  `json:"tenant_id"`
	AppID     string                  `json:"app_id"`
	Mode      Mode                    `json:"mode"`
	Status    ApplicationPolicyStatus `json:"status"`
	Methods   []AuthMethodPolicy      `json:"methods"`
	Version   uint64                  `json:"version"`
	UpdatedAt time.Time               `json:"updated_at"`
}

func (p ApplicationAuthPolicy) Clone() ApplicationAuthPolicy {
	p.Methods = append([]AuthMethodPolicy(nil), p.Methods...)
	return p
}

type ApplicationPolicyState struct {
	Version  uint64                  `json:"version"`
	Policies []ApplicationAuthPolicy `json:"policies,omitempty"`
}

func (s ApplicationPolicyState) Clone() ApplicationPolicyState {
	out := ApplicationPolicyState{Version: s.Version, Policies: make([]ApplicationAuthPolicy, len(s.Policies))}
	for i := range s.Policies {
		out.Policies[i] = s.Policies[i].Clone()
	}
	return out
}

func (s ApplicationPolicyState) Find(tenantID, appID string) (ApplicationAuthPolicy, bool) {
	for _, p := range s.Policies {
		if p.TenantID == tenantID && p.AppID == appID {
			return p.Clone(), true
		}
	}
	return ApplicationAuthPolicy{}, false
}

type ApplicationPolicyMachine struct{ now func() time.Time }

func NewApplicationPolicyMachine(now func() time.Time) *ApplicationPolicyMachine {
	if now == nil {
		now = time.Now
	}
	return &ApplicationPolicyMachine{now: now}
}

func (m *ApplicationPolicyMachine) Put(state ApplicationPolicyState, policy ApplicationAuthPolicy, actor string) (ApplicationPolicyState, []audit.Event, error) {
	policy.TenantID = strings.TrimSpace(policy.TenantID)
	policy.AppID = strings.TrimSpace(policy.AppID)
	if policy.Status == "" {
		policy.Status = ApplicationPolicyActive
	}
	if err := validateApplicationPolicy(policy); err != nil {
		return state, nil, err
	}
	next := state.Clone()
	index := -1
	for i := range next.Policies {
		if next.Policies[i].TenantID == policy.TenantID && next.Policies[i].AppID == policy.AppID {
			index = i
			break
		}
	}
	if index >= 0 {
		policy.Version = next.Policies[index].Version + 1
		next.Policies[index] = policy
	} else {
		policy.Version = 1
		next.Policies = append(next.Policies, policy)
	}
	policy.UpdatedAt = m.now()
	if index >= 0 {
		next.Policies[index].UpdatedAt = policy.UpdatedAt
	} else {
		next.Policies[len(next.Policies)-1].UpdatedAt = policy.UpdatedAt
	}
	next.Version++
	sort.Slice(next.Policies, func(i, j int) bool {
		return next.Policies[i].TenantID+"\x00"+next.Policies[i].AppID < next.Policies[j].TenantID+"\x00"+next.Policies[j].AppID
	})
	return next, []audit.Event{{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryApplication, Action: "authentication_policy.put", Outcome: audit.OutcomeSuccess, TenantID: policy.TenantID, AppID: policy.AppID, Actor: audit.Identity{ID: actor, TenantID: policy.TenantID}, StateVersion: next.Version, At: policy.UpdatedAt}}, nil
}

func (m *ApplicationPolicyMachine) SetStatus(state ApplicationPolicyState, tenantID, appID string, status ApplicationPolicyStatus, actor string) (ApplicationPolicyState, []audit.Event, error) {
	if status != ApplicationPolicyActive && status != ApplicationPolicySuspended {
		return state, nil, ErrInvalidApplicationPolicy
	}
	next := state.Clone()
	index := -1
	for i := range next.Policies {
		if next.Policies[i].TenantID == tenantID && next.Policies[i].AppID == appID {
			index = i
			break
		}
	}
	if index < 0 {
		return state, nil, ErrApplicationPolicyMissing
	}
	if next.Policies[index].Status == status {
		return state, nil, ErrInvalidApplicationPolicy
	}
	now := m.now()
	next.Version++
	next.Policies[index].Status = status
	next.Policies[index].Version++
	next.Policies[index].UpdatedAt = now
	return next, []audit.Event{{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryApplication, Action: "authentication_policy.status_changed", Outcome: audit.OutcomeSuccess, TenantID: tenantID, AppID: appID, Actor: audit.Identity{ID: actor, TenantID: tenantID}, StateVersion: next.Version, At: now}}, nil
}

func (m *ApplicationPolicyMachine) Remove(state ApplicationPolicyState, tenantID, appID, actor string) (ApplicationPolicyState, []audit.Event, error) {
	next := state.Clone()
	index := -1
	for i := range next.Policies {
		if next.Policies[i].TenantID == tenantID && next.Policies[i].AppID == appID {
			index = i
			break
		}
	}
	if index < 0 {
		return state, nil, ErrApplicationPolicyMissing
	}
	now := m.now()
	next.Version++
	next.Policies = append(next.Policies[:index], next.Policies[index+1:]...)
	return next, []audit.Event{{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryApplication, Action: "authentication_policy.removed", Outcome: audit.OutcomeSuccess, TenantID: tenantID, AppID: appID, Actor: audit.Identity{ID: actor, TenantID: tenantID}, StateVersion: next.Version, At: now}}, nil
}

func validateApplicationPolicy(p ApplicationAuthPolicy) error {
	if p.TenantID == "" || p.AppID == "" || p.Status != ApplicationPolicyActive && p.Status != ApplicationPolicySuspended || p.Mode != ModeFirst && p.Mode != ModeAny && p.Mode != ModeAll || len(p.Methods) == 0 {
		return ErrInvalidApplicationPolicy
	}
	seen := map[AuthMethod]bool{}
	for _, method := range p.Methods {
		if method.Method == "" || seen[method.Method] || method.MinimumAssurance < 0 || method.MaximumAge < 0 || method.Required && !method.Enabled {
			return ErrInvalidApplicationPolicy
		}
		seen[method.Method] = true
	}
	return nil
}

func methodForCredential(kind string) AuthMethod {
	switch kind {
	case CredentialPassword:
		return MethodPassword
	case CredentialSession:
		return MethodSession
	case CredentialBearer:
		return MethodBearer
	case CredentialAPIKey:
		return MethodAPIKey
	case CredentialMTLS:
		return MethodMTLS
	default:
		return ""
	}
}
