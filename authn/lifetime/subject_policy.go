package lifetime

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

// SubjectCredentialPolicy is a serializable subject-specific policy layer.
// Nil values inherit stricter platform, tenant, application, and method layers.
type SubjectCredentialPolicy struct {
	Name        string `json:"name"`
	TenantID    string `json:"tenant_id"`
	AppID       string `json:"app_id,omitempty"`
	SubjectType string `json:"subject_type"`
	SubjectID   string `json:"subject_id"`
	SessionKind string `json:"session_kind,omitempty"`

	SessionTTL     *time.Duration `json:"session_ttl,omitempty"`
	IdleTTL        *time.Duration `json:"idle_ttl,omitempty"`
	AccessTokenTTL *time.Duration `json:"access_token_ttl,omitempty"`
	RefreshTTL     *time.Duration `json:"refresh_ttl,omitempty"`

	MaxActiveSessions *int     `json:"max_active_sessions,omitempty"`
	DisabledMethods   []string `json:"disabled_methods,omitempty"`
	AllowRefresh      *bool    `json:"allow_refresh,omitempty"`
}

func (p SubjectCredentialPolicy) Validate() error {
	if strings.TrimSpace(p.Name) == "" || strings.TrimSpace(p.TenantID) == "" || strings.TrimSpace(p.SubjectType) == "" || strings.TrimSpace(p.SubjectID) == "" {
		return sdkerr.ErrInvalidArgument
	}
	return validatePolicy(p.Policy())
}

func (p SubjectCredentialPolicy) Policy() Policy {
	return Policy{
		SessionAbsoluteTTL: p.SessionTTL, SessionIdleTTL: p.IdleTTL, AccessTokenTTL: p.AccessTokenTTL, RefreshTokenTTL: p.RefreshTTL,
		MaxActiveSessions: p.MaxActiveSessions, DisabledMethods: append([]string(nil), p.DisabledMethods...), AllowRefresh: p.AllowRefresh,
	}
}

type SubjectPolicySelection struct {
	TenantID    string
	AppID       string
	SubjectType string
	SubjectID   string
	SessionKind string
}

// ResolveSubjectPolicies selects every matching named layer in deterministic
// name order. The caller then passes the returned layers after platform,
// tenant, application, and method layers to Resolver.Resolve.
func ResolveSubjectPolicies(selection SubjectPolicySelection, policies ...SubjectCredentialPolicy) ([]Policy, error) {
	selection.TenantID, selection.AppID = strings.TrimSpace(selection.TenantID), strings.TrimSpace(selection.AppID)
	selection.SubjectType, selection.SubjectID, selection.SessionKind = strings.TrimSpace(selection.SubjectType), strings.TrimSpace(selection.SubjectID), strings.TrimSpace(selection.SessionKind)
	if selection.TenantID == "" || selection.SubjectType == "" || selection.SubjectID == "" {
		return nil, sdkerr.ErrInvalidArgument
	}
	matched := make([]SubjectCredentialPolicy, 0)
	seen := make(map[string]struct{})
	for _, policy := range policies {
		policy.Name, policy.TenantID, policy.AppID = strings.TrimSpace(policy.Name), strings.TrimSpace(policy.TenantID), strings.TrimSpace(policy.AppID)
		policy.SubjectType, policy.SubjectID, policy.SessionKind = strings.TrimSpace(policy.SubjectType), strings.TrimSpace(policy.SubjectID), strings.TrimSpace(policy.SessionKind)
		if err := policy.Validate(); err != nil {
			return nil, fmt.Errorf("subject credential policy %q: %w", policy.Name, err)
		}
		name := policy.Name
		if _, exists := seen[name]; exists {
			return nil, fmt.Errorf("%w: duplicate subject credential policy %q", sdkerr.ErrInvalidArgument, name)
		}
		seen[name] = struct{}{}
		if policy.TenantID == selection.TenantID && policy.SubjectType == selection.SubjectType && policy.SubjectID == selection.SubjectID &&
			(policy.AppID == "" || policy.AppID == selection.AppID) && (policy.SessionKind == "" || policy.SessionKind == selection.SessionKind) {
			matched = append(matched, policy)
		}
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].Name < matched[j].Name })
	layers := make([]Policy, len(matched))
	for index, policy := range matched {
		layers[index] = policy.Policy()
	}
	return layers, nil
}
