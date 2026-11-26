package ladonauthz

import (
	"context"
	"fmt"
	"strings"

	"github.com/watertreestar/authz-sdk/authn"
	authorization "github.com/watertreestar/authz-sdk/authz"
	"github.com/watertreestar/authz-sdk/grant"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/sdkerr"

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
		return nil, sdkerr.ErrInvalidConfiguration
	}
	if grants == nil {
		return nil, sdkerr.ErrInvalidConfiguration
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
