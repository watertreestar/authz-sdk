package authorization

import (
	"fmt"
	"sort"
	"strings"
)

// FilterOperator is intentionally transport and storage neutral. The host
// translates the operator to its repository/query language.
type FilterOperator string

const (
	FilterEqual        FilterOperator = "eq"
	FilterNotEqual     FilterOperator = "neq"
	FilterIn           FilterOperator = "in"
	FilterNotIn        FilterOperator = "not_in"
	FilterContains     FilterOperator = "contains"
	FilterPrefix       FilterOperator = "prefix"
	FilterSuffix       FilterOperator = "suffix"
	FilterGreaterThan  FilterOperator = "gt"
	FilterGreaterEqual FilterOperator = "gte"
	FilterLessThan     FilterOperator = "lt"
	FilterLessEqual    FilterOperator = "lte"
)

// AttributeFilterPlan is one mandatory predicate in an EnforcementPlan.
// Multiple filters are combined with logical AND.
type AttributeFilterPlan struct {
	Attribute string
	Operator  FilterOperator
	Values    []string
}

// EnforcementPlan is the typed, storage-neutral form of authorization
// constraints. A host repository must enforce every populated field.
// Extensions only contains kinds explicitly enabled through a registry.
type EnforcementPlan struct {
	TenantID   string
	ProjectID  string
	Filters    []AttributeFilterPlan
	FieldAllow []string
	FieldDeny  []string
	Limit      int
	Extensions []Constraint
}

func (p EnforcementPlan) Clone() EnforcementPlan {
	p.Filters = append([]AttributeFilterPlan(nil), p.Filters...)
	for i := range p.Filters {
		p.Filters[i].Values = append([]string(nil), p.Filters[i].Values...)
	}
	p.FieldAllow = append([]string(nil), p.FieldAllow...)
	p.FieldDeny = append([]string(nil), p.FieldDeny...)
	p.Extensions = cloneConstraints(p.Extensions)
	return p
}

func (p EnforcementPlan) Empty() bool {
	return p.TenantID == "" && p.ProjectID == "" && len(p.Filters) == 0 && len(p.FieldAllow) == 0 && len(p.FieldDeny) == 0 && p.Limit == 0 && len(p.Extensions) == 0
}

// BuildEnforcementPlan validates, merges with logical AND, and converts the
// built-in constraints. Unknown kinds fail closed.
func BuildEnforcementPlan(groups ...[]Constraint) (EnforcementPlan, error) {
	return BuildEnforcementPlanWithRegistry(nil, groups...)
}

// BuildEnforcementPlanWithRegistry preserves explicitly registered extension
// constraints. The host executor must still fail closed if it cannot enforce one.
func BuildEnforcementPlanWithRegistry(registry *ConstraintRegistry, groups ...[]Constraint) (EnforcementPlan, error) {
	merged, err := MergeConstraintsWithRegistry(registry, groups...)
	if err != nil {
		return EnforcementPlan{}, err
	}
	var plan EnforcementPlan
	for _, constraint := range merged {
		switch constraint.Kind {
		case ConstraintTenant:
			plan.TenantID = constraintID(constraint)
		case ConstraintProject:
			plan.ProjectID = constraintID(constraint)
		case ConstraintAttributeFilter:
			attribute, _ := constraint.Attributes["attribute"].(string)
			operator, _ := constraint.Attributes["operator"].(string)
			plan.Filters = append(plan.Filters, AttributeFilterPlan{Attribute: strings.TrimSpace(attribute), Operator: FilterOperator(strings.TrimSpace(operator)), Values: stringValues(constraint.Attributes["values"])})
		case ConstraintFieldAllow:
			plan.FieldAllow = stringValues(constraint.Attributes["fields"])
		case ConstraintFieldDeny:
			plan.FieldDeny = stringValues(constraint.Attributes["fields"])
		case ConstraintLimit:
			plan.Limit, _ = intValue(constraint.Attributes["max"])
		default:
			plan.Extensions = append(plan.Extensions, cloneConstraint(constraint))
		}
	}
	sort.SliceStable(plan.Filters, func(i, j int) bool {
		left, right := plan.Filters[i], plan.Filters[j]
		if left.Attribute != right.Attribute {
			return left.Attribute < right.Attribute
		}
		if left.Operator != right.Operator {
			return left.Operator < right.Operator
		}
		return strings.Join(left.Values, "\x00") < strings.Join(right.Values, "\x00")
	})
	if err := plan.Validate(registry); err != nil {
		return EnforcementPlan{}, err
	}
	return plan, nil
}

// EnforcementPlan converts a decision into its mandatory execution plan.
func (d Decision) EnforcementPlan() (EnforcementPlan, error) {
	if d.Effect != EffectModify {
		if len(d.Constraints) != 0 {
			return EnforcementPlan{}, fmt.Errorf("%w: constraints require modify effect", ErrInvalidConstraint)
		}
		return EnforcementPlan{}, nil
	}
	if len(d.Constraints) == 0 {
		return EnforcementPlan{}, fmt.Errorf("%w: modify decision has no constraints", ErrInvalidConstraint)
	}
	plan, err := BuildEnforcementPlan(d.Constraints)
	if err != nil {
		return EnforcementPlan{}, err
	}
	if plan.Empty() {
		return EnforcementPlan{}, fmt.Errorf("%w: empty enforcement plan", ErrInvalidConstraint)
	}
	return plan, nil
}

// Validate checks a plan received across an SDK/host boundary.
func (p EnforcementPlan) Validate(registry *ConstraintRegistry) error {
	if p.Empty() || p.TenantID != strings.TrimSpace(p.TenantID) || p.ProjectID != strings.TrimSpace(p.ProjectID) || p.Limit < 0 || !canonicalStrings(p.FieldAllow) || !canonicalStrings(p.FieldDeny) {
		return ErrInvalidConstraint
	}
	for _, filter := range p.Filters {
		if strings.TrimSpace(filter.Attribute) == "" || filter.Attribute != strings.TrimSpace(filter.Attribute) || !validFilterOperator(filter.Operator) || !canonicalStrings(filter.Values) {
			return ErrInvalidConstraint
		}
		if filter.Operator != FilterIn && filter.Operator != FilterNotIn && len(filter.Values) != 1 {
			return ErrInvalidConstraint
		}
	}
	for _, extension := range p.Extensions {
		if _, builtIn := builtInConstraintKinds[extension.Kind]; builtIn || !registry.allows(extension.Kind) {
			return ErrInvalidConstraint
		}
		if err := validateConstraint(extension, registry); err != nil {
			return err
		}
	}
	return nil
}

func cloneConstraints(values []Constraint) []Constraint {
	out := make([]Constraint, len(values))
	for i, value := range values {
		out[i] = cloneConstraint(value)
	}
	return out
}

func cloneConstraint(value Constraint) Constraint {
	attributes := make(map[string]any, len(value.Attributes))
	for key, raw := range value.Attributes {
		attributes[key] = cloneConstraintValue(raw)
	}
	value.Attributes = attributes
	return value
}

func cloneConstraintValue(raw any) any {
	switch typed := raw.(type) {
	case []string:
		return append([]string(nil), typed...)
	case []any:
		out := make([]any, len(typed))
		for i, value := range typed {
			out[i] = cloneConstraintValue(value)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, value := range typed {
			out[key] = cloneConstraintValue(value)
		}
		return out
	default:
		return typed
	}
}

func canonicalStrings(values []string) bool {
	normalized := normalizeStrings(values)
	if len(normalized) != len(values) {
		return false
	}
	for i := range values {
		if values[i] != normalized[i] {
			return false
		}
	}
	return true
}

func validFilterOperator(value FilterOperator) bool {
	switch value {
	case FilterEqual, FilterNotEqual, FilterIn, FilterNotIn, FilterContains, FilterPrefix, FilterSuffix,
		FilterGreaterThan, FilterGreaterEqual, FilterLessThan, FilterLessEqual:
		return true
	default:
		return false
	}
}
