// Package policy defines immutable route declarations shared by HTTP adapters.
// Applications normally construct them through the security package.
package policy

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

type Mode string

const (
	PublicMode    Mode = "public"
	OptionalMode  Mode = "optional"
	RequiredMode  Mode = "required"
	EmbeddedMode  Mode = "embedded"
	AnonymousMode Mode = "anonymous"
	SharedMode    Mode = "shared"
)

// Definition is an isolated projection for policy compilers. Changing it does
// not change the original declaration or any previously compiled route.
type Definition struct {
	Mode            Mode
	AccountSystem   string
	EmbedProfile    string
	EmbedPermission string
	Expression      *core.PermissionExpression
	Resolve         func(*http.Request) (resource.Resource, error)
	Scene           string
	Requirement     authn.StepUpRequirement
	Enforcement     core.EnforcementPlanApplier
	ShareProfile    string
	SharePermission string
	Publication     func(*http.Request) (string, error)
	Write           bool
}

// Policy has no permissive zero value. Builder methods return new values.
type Policy struct {
	d         Definition
	err       error
	stepUpSet bool
}

func Public() Policy { return Policy{d: Definition{Mode: PublicMode}} }
func Optional(system string) Policy {
	return Policy{d: Definition{Mode: OptionalMode, AccountSystem: system}}
}
func Require(system string) Policy {
	return Policy{d: Definition{Mode: RequiredMode, AccountSystem: system}}
}

// Embedded is a resource-scoped application grant, with no user login context.
func Embedded(profile, permission string) Policy {
	return Policy{d: Definition{Mode: EmbeddedMode, EmbedProfile: profile, EmbedPermission: permission}}
}

// Anonymous selects a currently published visitor policy without a user identity.
func Anonymous(profile, permission string) Policy {
	return Policy{d: Definition{Mode: AnonymousMode, ShareProfile: profile, SharePermission: permission}}
}

// Shared requires a long share key or a derived short credential.
func Shared(profile, permission string) Policy {
	return Policy{d: Definition{Mode: SharedMode, ShareProfile: profile, SharePermission: permission}}
}
func (p Policy) Publication(resolve func(*http.Request) (string, error)) Policy {
	if resolve == nil || p.d.Publication != nil {
		return p.invalid("invalid or repeated publication resolver")
	}
	p.d.Publication = resolve
	return p
}

// Write explicitly marks an anonymous/shared operation as mutating. The
// publication must separately approve that exact write capability.
func (p Policy) Write() Policy {
	if p.d.Write {
		return p.invalid("repeated write declaration")
	}
	p.d.Write = true
	return p
}

func (p Policy) invalid(reason string) Policy {
	if p.err == nil {
		p.err = fmt.Errorf("%w: %s", sdkerr.ErrInvalidConfiguration, reason)
	}
	return p
}

// Permissions may be set once; use AllOf/AnyOf to make combination explicit.
func (p Policy) Permissions(expression core.PermissionExpression) Policy {
	if p.d.Expression != nil || expression.Validate() != nil {
		return p.invalid("invalid or repeated route permissions")
	}
	x := cloneExpression(expression)
	p.d.Expression = &x
	return p
}

func (p Policy) Resource(resolve func(*http.Request) (resource.Resource, error)) Policy {
	if resolve == nil || p.d.Resolve != nil {
		return p.invalid("invalid or repeated resource resolver")
	}
	p.d.Resolve = resolve
	return p
}

// StaticResource binds a route to an immutable static resource (at least Kind
// must be non-empty). Both the supplied resource and every per-request result
// are deep-copied so callers cannot mutate route state across requests.
func (p Policy) StaticResource(r resource.Resource) Policy {
	if !validName(r.Kind) || p.d.Resolve != nil {
		return p.invalid("invalid or repeated static resource")
	}
	stored := cloneResource(r)
	p.d.Resolve = func(*http.Request) (resource.Resource, error) {
		return cloneResource(stored), nil
	}
	return p
}

func (p Policy) Safe(scene string) Policy {
	if !validName(scene) || p.d.Scene != "" {
		return p.invalid("invalid or repeated safe scene")
	}
	p.d.Scene = scene
	return p
}

func (p Policy) StepUp(requirement authn.StepUpRequirement) Policy {
	if p.stepUpSet || requirement.MinimumAssurance < 0 || requirement.MaximumAge < 0 {
		return p.invalid("invalid or repeated step-up requirement")
	}
	for _, method := range requirement.RequiredMethods {
		if !validName(string(method)) {
			return p.invalid("invalid step-up method")
		}
	}
	p.stepUpSet = true
	requirement.RequiredMethods = slices.Clone(requirement.RequiredMethods)
	p.d.Requirement = requirement
	return p
}

func (p Policy) Enforce(applier core.EnforcementPlanApplier) Policy {
	if applier == nil || p.d.Enforcement != nil {
		return p.invalid("invalid or repeated enforcement applier")
	}
	p.d.Enforcement = applier
	return p
}

func (p Policy) Definition() (Definition, error) {
	if p.err != nil {
		return Definition{}, p.err
	}
	if p.d.Mode == AnonymousMode || p.d.Mode == SharedMode {
		if !validName(p.d.ShareProfile) || !validName(p.d.SharePermission) || strings.Contains(p.d.SharePermission, "*") || p.d.Resolve == nil || p.d.AccountSystem != "" || p.d.Expression != nil || p.d.Scene != "" || p.stepUpSet || p.d.Enforcement != nil || (p.d.Mode == AnonymousMode) != (p.d.Publication != nil) {
			return Definition{}, sdkerr.ErrInvalidConfiguration
		}
		return p.d, nil
	}
	if p.d.Publication != nil || p.d.Write || p.d.ShareProfile != "" || p.d.SharePermission != "" {
		return Definition{}, sdkerr.ErrInvalidConfiguration
	}
	if p.d.Mode == EmbeddedMode {
		if !validName(p.d.EmbedProfile) || !validName(p.d.EmbedPermission) || strings.Contains(p.d.EmbedPermission, "*") || p.d.Resolve == nil || p.d.AccountSystem != "" || p.d.Expression != nil || p.d.Scene != "" || p.stepUpSet || p.d.Enforcement != nil {
			return Definition{}, sdkerr.ErrInvalidConfiguration
		}
		return p.d, nil
	}
	switch p.d.Mode {
	case PublicMode:
		if p.d.AccountSystem != "" {
			return Definition{}, sdkerr.ErrInvalidConfiguration
		}
	case OptionalMode, RequiredMode:
		if !validName(p.d.AccountSystem) {
			return Definition{}, sdkerr.ErrInvalidConfiguration
		}
	default:
		return Definition{}, sdkerr.ErrInvalidConfiguration
	}
	if p.d.Mode != RequiredMode && (p.d.Expression != nil || p.d.Resolve != nil || p.d.Scene != "" || p.stepUpSet || p.d.Enforcement != nil) {
		return Definition{}, fmt.Errorf("%w: authorization requires a required-authentication route", sdkerr.ErrInvalidConfiguration)
	}
	if (p.d.Expression != nil) != (p.d.Resolve != nil) || ((p.d.Scene != "" || p.d.Enforcement != nil) && p.d.Expression == nil) {
		return Definition{}, fmt.Errorf("%w: route permissions and resource resolver must be configured together", sdkerr.ErrInvalidConfiguration)
	}
	d := p.d
	d.Requirement.RequiredMethods = slices.Clone(d.Requirement.RequiredMethods)
	if d.Expression != nil {
		x := cloneExpression(*d.Expression)
		d.Expression = &x
	}
	return d, nil
}

func cloneExpression(e core.PermissionExpression) core.PermissionExpression {
	n := core.PermissionExpression{Permission: e.Permission}
	if e.All != nil {
		n.All = make([]core.PermissionExpression, len(e.All))
		for i, c := range e.All {
			n.All[i] = cloneExpression(c)
		}
	}
	if e.Any != nil {
		n.Any = make([]core.PermissionExpression, len(e.Any))
		for i, c := range e.Any {
			n.Any[i] = cloneExpression(c)
		}
	}
	return n
}

func validName(s string) bool {
	return s != "" && s == strings.TrimSpace(s) && !strings.ContainsAny(s, "\r\n\t")
}

func cloneResource(r resource.Resource) resource.Resource {
	if r.Attributes != nil {
		attrs := make(map[string]any, len(r.Attributes))
		for k, v := range r.Attributes {
			attrs[k] = cloneAttributeValue(v)
		}
		r.Attributes = attrs
	}
	return r
}

func cloneAttributeValue(v any) any {
	switch value := v.(type) {
	case []string:
		return slices.Clone(value)
	case []any:
		out := make([]any, len(value))
		for i, item := range value {
			out[i] = cloneAttributeValue(item)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(value))
		for k, item := range value {
			out[k] = item
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(value))
		for k, item := range value {
			out[k] = cloneAttributeValue(item)
		}
		return out
	default:
		return v
	}
}
