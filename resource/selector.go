package resource

import (
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"

	"authz-sdk/sdkerr"
)

type ValueType string
type Operator string

const (
	ValueString    ValueType = "string"
	ValueNumber    ValueType = "number"
	ValueBool      ValueType = "bool"
	ValueStringSet ValueType = "string_set"

	OpEqual       Operator = "eq"
	OpNotEqual    Operator = "neq"
	OpIn          Operator = "in"
	OpNotIn       Operator = "not_in"
	OpPrefix      Operator = "prefix"
	OpGreaterThan Operator = "gt"
	OpAtLeast     Operator = "gte"
	OpLessThan    Operator = "lt"
	OpAtMost      Operator = "lte"
	OpContains    Operator = "contains"
	OpContainsAll Operator = "contains_all"
	OpOverlaps    Operator = "overlaps"
)

var (
	ErrSelectorInvalid  = sdkerr.New(sdkerr.CodeResourceSelectorInvalid, sdkerr.ClassInvalidArgument, "invalid resource selector")
	ErrSelectorConflict = sdkerr.New(sdkerr.CodeResourceSelectorConflict, sdkerr.ClassConflict, "resource selectors do not intersect")
)

type Predicate struct {
	Attribute    string    `json:"attribute"`
	Type         ValueType `json:"type"`
	Operator     Operator  `json:"operator"`
	StringValue  string    `json:"string_value,omitempty"`
	NumberValue  float64   `json:"number_value,omitempty"`
	BoolValue    bool      `json:"bool_value,omitempty"`
	StringValues []string  `json:"string_values,omitempty"`
}

func (selector Selector) Validate() error {
	_, err := selector.Normalize()
	return err
}

func (selector Selector) Normalize() (Selector, error) {
	normalized := selector
	normalized.TenantIDs = normalizeSet(selector.TenantIDs)
	normalized.AppIDs = normalizeSet(selector.AppIDs)
	normalized.Kinds = normalizeSet(append(append([]string(nil), selector.Kinds...), selector.Kind))
	normalized.Namespaces = normalizeSet(append(append([]string(nil), selector.Namespaces...), selector.Namespace))
	normalized.ProjectIDs = normalizeSet(selector.ProjectIDs)
	normalized.IDs = normalizeSet(selector.IDs)
	normalized.Kind, normalized.Namespace, normalized.Attributes = "", "", nil
	normalized.Predicates = make([]Predicate, 0, len(selector.Predicates)+len(selector.Attributes))
	for _, predicate := range selector.Predicates {
		value, err := normalizePredicate(predicate)
		if err != nil {
			return Selector{}, err
		}
		normalized.Predicates = append(normalized.Predicates, value)
	}
	keys := make([]string, 0, len(selector.Attributes))
	for key := range selector.Attributes {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		predicate, err := legacyPredicate(key, selector.Attributes[key])
		if err != nil {
			return Selector{}, err
		}
		normalized.Predicates = append(normalized.Predicates, predicate)
	}
	sort.Slice(normalized.Predicates, func(i, j int) bool {
		left, right := normalized.Predicates[i], normalized.Predicates[j]
		return left.Attribute+string(left.Type)+string(left.Operator) < right.Attribute+string(right.Type)+string(right.Operator)
	})
	for i := range normalized.Predicates {
		for j := i + 1; j < len(normalized.Predicates); j++ {
			if predicatesConflict(normalized.Predicates[i], normalized.Predicates[j]) {
				return Selector{}, ErrSelectorConflict
			}
		}
	}
	return normalized, nil
}

func (selector Selector) Match(resource Resource) (bool, error) {
	normalized, err := selector.Normalize()
	if err != nil {
		return false, err
	}
	if resource.Kind == "" && resource.ID == "" && resource.AppID == "" && resource.ProjectID == "" && resource.Namespace == "" || !matchesSet(normalized.TenantIDs, resource.TenantID) || !matchesSet(normalized.AppIDs, resource.AppID) || !matchesSet(normalized.Kinds, resource.Kind) || !matchesSet(normalized.Namespaces, resource.Namespace) || !matchesSet(normalized.ProjectIDs, resource.ProjectID) || !matchesSet(normalized.IDs, resource.ID) {
		return false, nil
	}
	for _, predicate := range normalized.Predicates {
		if !predicateMatch(predicate, resource.Attributes[predicate.Attribute]) {
			return false, nil
		}
	}
	return true, nil
}

// Contains is deliberately conservative for predicates: it proves containment
// only when every outer predicate is also present in the inner selector.
func (selector Selector) Contains(inner Selector) (bool, error) {
	outerNormalized, err := selector.Normalize()
	if err != nil {
		return false, err
	}
	innerNormalized, err := inner.Normalize()
	if err != nil {
		return false, err
	}
	if !setContains(outerNormalized.TenantIDs, innerNormalized.TenantIDs) || !setContains(outerNormalized.AppIDs, innerNormalized.AppIDs) || !setContains(outerNormalized.Kinds, innerNormalized.Kinds) || !setContains(outerNormalized.Namespaces, innerNormalized.Namespaces) || !setContains(outerNormalized.ProjectIDs, innerNormalized.ProjectIDs) || !setContains(outerNormalized.IDs, innerNormalized.IDs) {
		return false, nil
	}
	for _, predicate := range outerNormalized.Predicates {
		found := false
		for _, candidate := range innerNormalized.Predicates {
			if reflect.DeepEqual(predicate, candidate) {
				found = true
				break
			}
		}
		if !found {
			return false, nil
		}
	}
	return true, nil
}

func (selector Selector) Intersect(other Selector) (Selector, error) {
	left, err := selector.Normalize()
	if err != nil {
		return Selector{}, err
	}
	right, err := other.Normalize()
	if err != nil {
		return Selector{}, err
	}
	result := Selector{}
	for target, pair := range map[*[]string][2][]string{
		&result.TenantIDs:  {left.TenantIDs, right.TenantIDs},
		&result.AppIDs:     {left.AppIDs, right.AppIDs},
		&result.Kinds:      {left.Kinds, right.Kinds},
		&result.Namespaces: {left.Namespaces, right.Namespaces},
		&result.ProjectIDs: {left.ProjectIDs, right.ProjectIDs},
		&result.IDs:        {left.IDs, right.IDs},
	} {
		value, compatible := intersectSet(pair[0], pair[1])
		if !compatible {
			return Selector{}, ErrSelectorConflict
		}
		*target = value
	}
	result.Predicates = append(append([]Predicate(nil), left.Predicates...), right.Predicates...)
	return result.Normalize()
}

func normalizePredicate(predicate Predicate) (Predicate, error) {
	predicate.Attribute = strings.TrimSpace(predicate.Attribute)
	predicate.StringValue = strings.TrimSpace(predicate.StringValue)
	predicate.StringValues = normalizeSet(predicate.StringValues)
	if predicate.Attribute == "" {
		return Predicate{}, ErrSelectorInvalid
	}
	valid := false
	switch predicate.Type {
	case ValueString:
		valid = (predicate.Operator == OpEqual || predicate.Operator == OpNotEqual || predicate.Operator == OpPrefix) && predicate.StringValue != "" || (predicate.Operator == OpIn || predicate.Operator == OpNotIn) && len(predicate.StringValues) != 0
	case ValueNumber:
		valid = slices.Contains([]Operator{OpEqual, OpNotEqual, OpGreaterThan, OpAtLeast, OpLessThan, OpAtMost}, predicate.Operator)
	case ValueBool:
		valid = predicate.Operator == OpEqual || predicate.Operator == OpNotEqual
	case ValueStringSet:
		valid = slices.Contains([]Operator{OpContains, OpContainsAll, OpOverlaps}, predicate.Operator) && len(predicate.StringValues) != 0
	}
	if !valid {
		return Predicate{}, ErrSelectorInvalid
	}
	return predicate, nil
}

func predicateMatch(predicate Predicate, actual any) bool {
	switch predicate.Type {
	case ValueString:
		value, ok := actual.(string)
		if !ok {
			return false
		}
		switch predicate.Operator {
		case OpEqual:
			return value == predicate.StringValue
		case OpNotEqual:
			return value != predicate.StringValue
		case OpPrefix:
			return strings.HasPrefix(value, predicate.StringValue)
		case OpIn:
			return slices.Contains(predicate.StringValues, value)
		case OpNotIn:
			return !slices.Contains(predicate.StringValues, value)
		}
	case ValueNumber:
		value, ok := asNumber(actual)
		if !ok {
			return false
		}
		switch predicate.Operator {
		case OpEqual:
			return value == predicate.NumberValue
		case OpNotEqual:
			return value != predicate.NumberValue
		case OpGreaterThan:
			return value > predicate.NumberValue
		case OpAtLeast:
			return value >= predicate.NumberValue
		case OpLessThan:
			return value < predicate.NumberValue
		case OpAtMost:
			return value <= predicate.NumberValue
		}
	case ValueBool:
		value, ok := actual.(bool)
		return ok && (predicate.Operator == OpEqual && value == predicate.BoolValue || predicate.Operator == OpNotEqual && value != predicate.BoolValue)
	case ValueStringSet:
		values, ok := asStrings(actual)
		if !ok {
			return false
		}
		switch predicate.Operator {
		case OpContains:
			return slices.Contains(values, predicate.StringValues[0])
		case OpContainsAll:
			return allIn(predicate.StringValues, values)
		case OpOverlaps:
			return len(intersection(values, predicate.StringValues)) != 0
		}
	}
	return false
}

func legacyPredicate(key string, value any) (Predicate, error) {
	switch typed := value.(type) {
	case string:
		return normalizePredicate(Predicate{Attribute: key, Type: ValueString, Operator: OpEqual, StringValue: typed})
	case bool:
		return normalizePredicate(Predicate{Attribute: key, Type: ValueBool, Operator: OpEqual, BoolValue: typed})
	case []string:
		return normalizePredicate(Predicate{Attribute: key, Type: ValueStringSet, Operator: OpContainsAll, StringValues: typed})
	default:
		if number, ok := asNumber(value); ok {
			return normalizePredicate(Predicate{Attribute: key, Type: ValueNumber, Operator: OpEqual, NumberValue: number})
		}
		return Predicate{}, fmt.Errorf("%w: unsupported attribute type", ErrSelectorInvalid)
	}
}

func predicatesConflict(left, right Predicate) bool {
	if left.Attribute != right.Attribute || left.Type != right.Type || left.Operator != OpEqual || right.Operator != OpEqual {
		return false
	}
	switch left.Type {
	case ValueString:
		return left.StringValue != right.StringValue
	case ValueNumber:
		return left.NumberValue != right.NumberValue
	case ValueBool:
		return left.BoolValue != right.BoolValue
	}
	return false
}

func normalizeSet(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" && !slices.Contains(result, value) {
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}

func matchesSet(values []string, value string) bool {
	return len(values) == 0 || slices.Contains(values, value)
}
func setContains(outer, inner []string) bool {
	return len(outer) == 0 || len(inner) != 0 && allIn(inner, outer)
}
func allIn(values, allowed []string) bool {
	for _, value := range values {
		if !slices.Contains(allowed, value) {
			return false
		}
	}
	return true
}
func intersection(left, right []string) []string {
	result := make([]string, 0)
	for _, value := range left {
		if slices.Contains(right, value) {
			result = append(result, value)
		}
	}
	return normalizeSet(result)
}
func intersectSet(left, right []string) ([]string, bool) {
	if len(left) == 0 {
		return append([]string(nil), right...), true
	}
	if len(right) == 0 {
		return append([]string(nil), left...), true
	}
	result := intersection(left, right)
	return result, len(result) != 0
}
func asStrings(value any) ([]string, bool) {
	switch typed := value.(type) {
	case []string:
		return typed, true
	case []any:
		result := make([]string, len(typed))
		for i, item := range typed {
			stringValue, ok := item.(string)
			if !ok {
				return nil, false
			}
			result[i] = stringValue
		}
		return result, true
	}
	return nil, false
}
func asNumber(value any) (float64, bool) {
	switch typed := value.(type) {
	case int:
		return float64(typed), true
	case int8:
		return float64(typed), true
	case int16:
		return float64(typed), true
	case int32:
		return float64(typed), true
	case int64:
		return float64(typed), true
	case uint:
		return float64(typed), true
	case uint8:
		return float64(typed), true
	case uint16:
		return float64(typed), true
	case uint32:
		return float64(typed), true
	case uint64:
		return float64(typed), true
	case float32:
		return float64(typed), true
	case float64:
		return typed, true
	}
	return 0, false
}
