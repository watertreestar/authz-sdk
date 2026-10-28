package relationship

import (
	"fmt"
	"slices"
	"strings"
)

type RewriteKind string
type ConditionOperator string
type ConditionType string

const (
	RewriteRelation       RewriteKind = "relation"
	RewriteComputed       RewriteKind = "computed"
	RewriteUnion          RewriteKind = "union"
	RewriteIntersection   RewriteKind = "intersection"
	RewriteExclusion      RewriteKind = "exclusion"
	RewriteTupleToUserset RewriteKind = "tuple_to_userset"

	ConditionString ConditionType = "string"
	ConditionNumber ConditionType = "number"
	ConditionBool   ConditionType = "bool"

	ConditionEqual    ConditionOperator = "eq"
	ConditionNotEqual ConditionOperator = "neq"
	ConditionIn       ConditionOperator = "in"
	ConditionExists   ConditionOperator = "exists"
)

type Schema struct {
	TenantID    string                 `json:"tenant_id"`
	ObjectTypes []ObjectTypeDefinition `json:"object_types"`
	Caveats     []CaveatDefinition     `json:"caveats,omitempty"`
}

type ObjectTypeDefinition struct {
	Name        string                 `json:"name"`
	Relations   []RelationDefinition   `json:"relations,omitempty"`
	Permissions []PermissionDefinition `json:"permissions,omitempty"`
}

type SubjectType struct {
	Type     string `json:"type"`
	Relation string `json:"relation,omitempty"`
}

type RelationDefinition struct {
	Name            string        `json:"name"`
	AllowedSubjects []SubjectType `json:"allowed_subjects"`
}

type PermissionDefinition struct {
	Name    string  `json:"name"`
	Rewrite Rewrite `json:"rewrite"`
}

type Rewrite struct {
	Kind             RewriteKind `json:"kind"`
	Relation         string      `json:"relation,omitempty"`
	TuplesetRelation string      `json:"tupleset_relation,omitempty"`
	ComputedRelation string      `json:"computed_relation,omitempty"`
	Children         []Rewrite   `json:"children,omitempty"`
}

type CaveatDefinition struct {
	Name       string      `json:"name"`
	Conditions []Condition `json:"conditions"`
}

type Condition struct {
	Key          string            `json:"key"`
	Type         ConditionType     `json:"type"`
	Operator     ConditionOperator `json:"operator"`
	StringValue  string            `json:"string_value,omitempty"`
	StringValues []string          `json:"string_values,omitempty"`
	NumberValue  float64           `json:"number_value,omitempty"`
	BoolValue    bool              `json:"bool_value,omitempty"`
}

func (schema Schema) Validate() error {
	if trim(schema.TenantID) == "" || len(schema.ObjectTypes) == 0 {
		return ErrInvalid
	}
	typeNames := make([]string, 0, len(schema.ObjectTypes))
	for _, objectType := range schema.ObjectTypes {
		if trim(objectType.Name) == "" || slices.Contains(typeNames, trim(objectType.Name)) {
			return ErrInvalid
		}
		typeNames = append(typeNames, trim(objectType.Name))
		names := []string{}
		for _, relation := range objectType.Relations {
			if trim(relation.Name) == "" || len(relation.AllowedSubjects) == 0 || slices.Contains(names, trim(relation.Name)) {
				return ErrInvalid
			}
			names = append(names, trim(relation.Name))
			for _, subject := range relation.AllowedSubjects {
				if trim(subject.Type) == "" {
					return ErrInvalid
				}
			}
		}
		for _, permission := range objectType.Permissions {
			if trim(permission.Name) == "" || slices.Contains(names, trim(permission.Name)) || validateRewrite(permission.Rewrite) != nil {
				return ErrInvalid
			}
			names = append(names, trim(permission.Name))
		}
	}
	for _, objectType := range schema.ObjectTypes {
		for _, relation := range objectType.Relations {
			for _, subject := range relation.AllowedSubjects {
				if !slices.Contains(typeNames, trim(subject.Type)) {
					return ErrInvalid
				}
				if subject.Relation != "" && !schema.hasName(subject.Type, subject.Relation) {
					return ErrInvalid
				}
			}
		}
	}
	caveats := []string{}
	for _, caveat := range schema.Caveats {
		if trim(caveat.Name) == "" || len(caveat.Conditions) == 0 || slices.Contains(caveats, trim(caveat.Name)) {
			return ErrInvalid
		}
		caveats = append(caveats, trim(caveat.Name))
		for _, condition := range caveat.Conditions {
			if validateCondition(condition) != nil {
				return ErrInvalid
			}
		}
	}
	return nil
}

func validateRewrite(rewrite Rewrite) error {
	switch rewrite.Kind {
	case RewriteRelation, RewriteComputed:
		if trim(rewrite.Relation) == "" {
			return ErrInvalid
		}
	case RewriteTupleToUserset:
		if trim(rewrite.TuplesetRelation) == "" || trim(rewrite.ComputedRelation) == "" {
			return ErrInvalid
		}
	case RewriteUnion, RewriteIntersection:
		if len(rewrite.Children) < 2 {
			return ErrInvalid
		}
	case RewriteExclusion:
		if len(rewrite.Children) != 2 {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	for _, child := range rewrite.Children {
		if err := validateRewrite(child); err != nil {
			return err
		}
	}
	return nil
}

func validateCondition(condition Condition) error {
	if trim(condition.Key) == "" || !slices.Contains([]ConditionType{ConditionString, ConditionNumber, ConditionBool}, condition.Type) || !slices.Contains([]ConditionOperator{ConditionEqual, ConditionNotEqual, ConditionIn, ConditionExists}, condition.Operator) {
		return ErrInvalid
	}
	if condition.Operator == ConditionIn && (condition.Type != ConditionString || len(condition.StringValues) == 0) {
		return ErrInvalid
	}
	return nil
}

func (schema Schema) objectType(name string) (ObjectTypeDefinition, bool) {
	for _, objectType := range schema.ObjectTypes {
		if trim(objectType.Name) == trim(name) {
			return objectType, true
		}
	}
	return ObjectTypeDefinition{}, false
}

func (schema Schema) relation(objectType, name string) (RelationDefinition, bool) {
	definition, ok := schema.objectType(objectType)
	if !ok {
		return RelationDefinition{}, false
	}
	for _, relation := range definition.Relations {
		if trim(relation.Name) == trim(name) {
			return relation, true
		}
	}
	return RelationDefinition{}, false
}

func (schema Schema) permission(objectType, name string) (PermissionDefinition, bool) {
	definition, ok := schema.objectType(objectType)
	if !ok {
		return PermissionDefinition{}, false
	}
	for _, permission := range definition.Permissions {
		if trim(permission.Name) == trim(name) {
			return permission, true
		}
	}
	return PermissionDefinition{}, false
}

func (schema Schema) hasName(objectType, name string) bool {
	_, relation := schema.relation(objectType, name)
	_, permission := schema.permission(objectType, name)
	return relation || permission
}

func (schema Schema) caveat(name string) (CaveatDefinition, bool) {
	for _, caveat := range schema.Caveats {
		if trim(caveat.Name) == trim(name) {
			return caveat, true
		}
	}
	return CaveatDefinition{}, false
}

func (schema Schema) ValidateTuple(tuple Tuple) error {
	if schema.Validate() != nil || trim(tuple.TenantID) != trim(schema.TenantID) || trim(tuple.Resource.Type) == "" || trim(tuple.Resource.ID) == "" || trim(tuple.Relation) == "" || trim(tuple.Subject.Type) == "" || trim(tuple.Subject.ID) == "" {
		return ErrInvalid
	}
	relation, ok := schema.relation(tuple.Resource.Type, tuple.Relation)
	if !ok {
		return ErrInvalid
	}
	allowed := false
	for _, subject := range relation.AllowedSubjects {
		if trim(subject.Type) == trim(tuple.Subject.Type) && trim(subject.Relation) == trim(tuple.SubjectRelation) {
			allowed = true
			break
		}
	}
	if !allowed {
		return ErrInvalid
	}
	if tuple.Caveat != "" {
		if _, ok := schema.caveat(tuple.Caveat); !ok {
			return fmt.Errorf("%w: unknown caveat", ErrInvalid)
		}
	}
	return nil
}

func normalizedConditionStrings(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" && !slices.Contains(result, value) {
			result = append(result, value)
		}
	}
	return result
}
