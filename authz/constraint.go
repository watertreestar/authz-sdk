package authorization

import (
	"fmt"
	"sort"
	"strings"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

const (
	ConstraintTenant          = "tenant"
	ConstraintProject         = "project"
	ConstraintAttributeFilter = "attribute_filter"
	ConstraintFieldAllow      = "field_allow"
	ConstraintFieldDeny       = "field_deny"
	ConstraintLimit           = "limit"
)

var (
	ErrInvalidConstraint  = sdkerr.New(sdkerr.CodeConstraintInvalid, sdkerr.ClassInvalidArgument, "invalid authorization constraint")
	ErrConstraintConflict = sdkerr.New(sdkerr.CodeConstraintConflict, sdkerr.ClassPermissionDenied, "authorization constraint conflict")
)

var builtInConstraintKinds = map[string]struct{}{
	ConstraintTenant: {}, ConstraintProject: {}, ConstraintAttributeFilter: {},
	ConstraintFieldAllow: {}, ConstraintFieldDeny: {}, ConstraintLimit: {},
}

// ConstraintRegistry explicitly enables host-defined constraint kinds. The
// built-in kinds are always enabled; unknown kinds fail closed by default.
type ConstraintRegistry struct{ extensions map[string]struct{} }

func NewConstraintRegistry(kinds ...string) (*ConstraintRegistry, error) {
	registry := &ConstraintRegistry{extensions: make(map[string]struct{}, len(kinds))}
	for _, kind := range kinds {
		kind = strings.TrimSpace(kind)
		if kind == "" {
			return nil, ErrInvalidConstraint
		}
		registry.extensions[kind] = struct{}{}
	}
	return registry, nil
}

func (r *ConstraintRegistry) allows(kind string) bool {
	if _, ok := builtInConstraintKinds[kind]; ok {
		return true
	}
	if r == nil {
		return false
	}
	_, ok := r.extensions[kind]
	return ok
}

func TenantConstraint(id string) Constraint {
	return Constraint{Kind: ConstraintTenant, Attributes: map[string]any{"id": id}}
}
func ProjectConstraint(id string) Constraint {
	return Constraint{Kind: ConstraintProject, Attributes: map[string]any{"id": id}}
}
func AttributeFilter(attribute, operator string, values ...string) Constraint {
	return Constraint{Kind: ConstraintAttributeFilter, Attributes: map[string]any{"attribute": attribute, "operator": operator, "values": append([]string(nil), values...)}}
}
func FieldAllow(fields ...string) Constraint {
	return Constraint{Kind: ConstraintFieldAllow, Attributes: map[string]any{"fields": append([]string(nil), fields...)}}
}
func FieldDeny(fields ...string) Constraint {
	return Constraint{Kind: ConstraintFieldDeny, Attributes: map[string]any{"fields": append([]string(nil), fields...)}}
}
func Limit(max int) Constraint {
	return Constraint{Kind: ConstraintLimit, Attributes: map[string]any{"max": max}}
}

func ValidateConstraint(c Constraint) error {
	return validateConstraint(c, nil)
}

func validateConstraint(c Constraint, registry *ConstraintRegistry) error {
	c.Kind = strings.TrimSpace(c.Kind)
	if c.Kind == "" || c.Attributes == nil {
		return ErrInvalidConstraint
	}
	if !registry.allows(c.Kind) {
		return ErrInvalidConstraint
	}
	switch c.Kind {
	case ConstraintTenant, ConstraintProject:
		if constraintID(c) == "" {
			return ErrInvalidConstraint
		}
	case ConstraintFieldAllow, ConstraintFieldDeny:
		if len(stringValues(c.Attributes["fields"])) == 0 {
			return ErrInvalidConstraint
		}
	case ConstraintLimit:
		if value, ok := intValue(c.Attributes["max"]); !ok || value <= 0 {
			return ErrInvalidConstraint
		}
	case ConstraintAttributeFilter:
		attribute, aok := c.Attributes["attribute"].(string)
		operator, ook := c.Attributes["operator"].(string)
		if !aok || !ook || strings.TrimSpace(attribute) == "" || strings.TrimSpace(operator) == "" || len(stringValues(c.Attributes["values"])) == 0 {
			return ErrInvalidConstraint
		}
	}
	return nil
}

func NormalizeConstraints(values []Constraint) ([]Constraint, error) {
	return NormalizeConstraintsWithRegistry(values, nil)
}

func NormalizeConstraintsWithRegistry(values []Constraint, registry *ConstraintRegistry) ([]Constraint, error) {
	out := make([]Constraint, 0, len(values))
	for _, c := range values {
		c.Kind = strings.TrimSpace(c.Kind)
		if err := validateConstraint(c, registry); err != nil {
			return nil, fmt.Errorf("%w: %s", err, c.Kind)
		}
		attributes := make(map[string]any, len(c.Attributes))
		for k, v := range c.Attributes {
			switch typed := v.(type) {
			case []string:
				attributes[k] = normalizeStrings(typed)
			default:
				attributes[k] = typed
			}
		}
		c.Attributes = attributes
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out, nil
}

// MergeConstraints applies logical AND. Conflicting tenant/project bounds fail closed.
func MergeConstraints(groups ...[]Constraint) ([]Constraint, error) {
	return MergeConstraintsWithRegistry(nil, groups...)
}

func MergeConstraintsWithRegistry(registry *ConstraintRegistry, groups ...[]Constraint) ([]Constraint, error) {
	all := []Constraint{}
	for _, g := range groups {
		normalized, err := NormalizeConstraintsWithRegistry(g, registry)
		if err != nil {
			return nil, err
		}
		all = append(all, normalized...)
	}
	result := []Constraint{}
	ids := map[string]string{}
	allows := [][]string{}
	denies := []string{}
	limit := 0
	for _, c := range all {
		switch c.Kind {
		case ConstraintTenant, ConstraintProject:
			id := constraintID(c)
			if current := ids[c.Kind]; current != "" && current != id {
				return nil, fmt.Errorf("%w: %s", ErrConstraintConflict, c.Kind)
			}
			ids[c.Kind] = id
		case ConstraintFieldAllow:
			allows = append(allows, stringValues(c.Attributes["fields"]))
		case ConstraintFieldDeny:
			denies = append(denies, stringValues(c.Attributes["fields"])...)
		case ConstraintLimit:
			value, _ := intValue(c.Attributes["max"])
			if limit == 0 || value < limit {
				limit = value
			}
		default:
			result = append(result, c)
		}
	}
	for _, kind := range []string{ConstraintTenant, ConstraintProject} {
		if ids[kind] != "" {
			result = append(result, Constraint{Kind: kind, Attributes: map[string]any{"id": ids[kind]}})
		}
	}
	if len(allows) > 0 {
		fields := allows[0]
		for _, next := range allows[1:] {
			fields = intersect(fields, next)
		}
		if len(fields) == 0 {
			return nil, fmt.Errorf("%w: field allow", ErrConstraintConflict)
		}
		result = append(result, FieldAllow(fields...))
	}
	if len(denies) > 0 {
		result = append(result, FieldDeny(normalizeStrings(denies)...))
	}
	if limit > 0 {
		result = append(result, Limit(limit))
	}
	return NormalizeConstraintsWithRegistry(result, registry)
}

func constraintID(c Constraint) string {
	keys := []string{"id"}
	if c.Kind == ConstraintTenant {
		keys = append(keys, "tenant_id")
	}
	if c.Kind == ConstraintProject {
		keys = append(keys, "project_id")
	}
	for _, key := range keys {
		if value, ok := c.Attributes[key].(string); ok && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
func stringValues(value any) []string {
	switch typed := value.(type) {
	case []string:
		return normalizeStrings(typed)
	case []any:
		out := []string{}
		for _, v := range typed {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
		return normalizeStrings(out)
	default:
		return nil
	}
}
func intValue(value any) (int, bool) {
	switch v := value.(type) {
	case int:
		return v, true
	case int32:
		return int(v), true
	case int64:
		return int(v), true
	case float64:
		if v == float64(int(v)) {
			return int(v), true
		}
	}
	return 0, false
}
func normalizeStrings(values []string) []string {
	set := map[string]bool{}
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			set[v] = true
		}
	}
	out := make([]string, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}
func intersect(left, right []string) []string {
	set := map[string]bool{}
	for _, v := range right {
		set[v] = true
	}
	out := []string{}
	for _, v := range left {
		if set[v] {
			out = append(out, v)
		}
	}
	return normalizeStrings(out)
}
