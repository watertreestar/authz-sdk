package ladonauthz

import (
	"context"
	"errors"
	"fmt"
	"strings"

	legacyauthz "authz-sdk"
	"authz-sdk/authn"
	authorization "authz-sdk/authz"
	"authz-sdk/grant"
	"authz-sdk/resource"

	"github.com/ory/ladon"
	pkgerrors "github.com/pkg/errors"
)

// Authorizer combines business grants with Ladon resource policies.
type Authorizer struct {
	warden   ladon.Warden
	grants   grant.Store
	expander grant.PermissionExpander
}

func New(warden ladon.Warden, grants grant.Store, expander grant.PermissionExpander) (*Authorizer, error) {
	if warden == nil {
		return nil, errors.New("ladon warden is required")
	}
	if grants == nil {
		return nil, errors.New("grant store is required")
	}
	return &Authorizer{warden: warden, grants: grants, expander: expander}, nil
}

func (a *Authorizer) Authorize(ctx context.Context, principal authn.Principal, permission string, target resource.Resource) (authorization.Decision, error) {
	permission = strings.TrimSpace(permission)
	if permission == "" {
		return authorization.Deny("permission is required", "sdk"), nil
	}
	if principal.ID == "" || principal.TenantID == "" {
		return authorization.Deny("principal id and tenant are required", "sdk"), nil
	}
	if target.TenantID == "" {
		target.TenantID = principal.TenantID
	}
	if target.TenantID != principal.TenantID {
		return authorization.Deny("tenant boundary violation", "tenant"), nil
	}
	if err := target.Validate(); err != nil {
		return authorization.Decision{}, err
	}

	permissions, err := a.grants.EffectivePermissions(ctx, principal.TenantID, string(principal.Type), principal.ID, a.expander)
	if err != nil {
		return authorization.Decision{}, err
	}
	if !contains(permissions, permission) {
		return authorization.Deny("subject does not have the required permission", "grant"), nil
	}

	request := &ladon.Request{
		Subject:  SubjectKey(principal),
		Action:   permission,
		Resource: target.URI(),
		Context: ladon.Context{
			"tenant_id":           principal.TenantID,
			"subject_attributes":  principal.Attributes,
			"resource_attributes": target.Attributes,
			"actor":               principal.Actor,
		},
	}
	if err := a.warden.IsAllowed(ctx, request); err != nil {
		cause := pkgerrors.Cause(err)
		switch cause {
		case ladon.ErrRequestForcefullyDenied:
			return authorization.Deny("explicit deny policy matched", "ladon"), nil
		case ladon.ErrRequestDenied:
			return authorization.Deny("no allow policy matched", "ladon"), nil
		default:
			return authorization.Decision{}, fmt.Errorf("ladon authorization: %w", err)
		}
	}
	return authorization.Allow("grant and resource policy allowed the request", "ladon"), nil
}

// LegacyAdapter implements the original root Authorizer interface.
type LegacyAdapter struct {
	Authorizer *Authorizer
}

func (a LegacyAdapter) Authorize(ctx context.Context, subject legacyauthz.Subject, permission string, target legacyauthz.Resource) (legacyauthz.Decision, error) {
	if a.Authorizer == nil {
		return legacyauthz.Decision{}, errors.New("ladon authorizer is nil")
	}
	tenantID := target.TenantID
	if tenantID == "" {
		tenantID = subject.TenantID
	}
	decision, err := a.Authorizer.Authorize(ctx, legacyauthz.SubjectToPrincipal(subject), permission, resource.Resource{
		Scheme:     target.Scheme,
		TenantID:   tenantID,
		AppID:      target.AppID,
		Kind:       target.Type,
		Namespace:  target.Namespace,
		Name:       target.Name,
		ID:         target.ID,
		Attributes: stringMapToAny(target.Attributes),
	})
	if err != nil {
		return legacyauthz.Decision{}, err
	}
	return legacyauthz.Decision{
		Allowed:     decision.Allowed(),
		Effect:      decision.Effect,
		Reason:      decision.Reason,
		Constraints: decision.Constraints,
		Source:      decision.Source,
	}, nil
}

func SubjectKey(principal authn.Principal) string {
	return string(principal.Type) + ":" + principal.TenantID + ":" + principal.ID
}

func NewTenantPolicy(id, tenantID, subjectPattern, action, resourcePattern, effect string) *ladon.DefaultPolicy {
	return &ladon.DefaultPolicy{
		ID:        id,
		Subjects:  []string{subjectPattern},
		Actions:   []string{action},
		Resources: []string{resourcePattern},
		Effect:    effect,
		Conditions: ladon.Conditions{
			"tenant_id": &ladon.StringEqualCondition{Equals: tenantID},
		},
	}
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func stringMapToAny(values map[string]string) map[string]any {
	if values == nil {
		return nil
	}
	out := make(map[string]any, len(values))
	for key, value := range values {
		out[key] = value
	}
	return out
}
