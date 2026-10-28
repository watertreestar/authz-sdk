package relationship

import (
	"fmt"
	"slices"
)

func (snapshot Snapshot) evaluate(request CheckRequest, resource Object, name string, depth, limit int, visited map[string]bool) ([]Tuple, int, bool, error) {
	if depth >= limit {
		return nil, depth, false, nil
	}
	key := request.TenantID + "\x00" + resource.Type + "\x00" + resource.ID + "\x00" + name
	if visited[key] {
		return nil, depth, false, nil
	}
	visited[key] = true
	defer delete(visited, key)
	if permission, ok := snapshot.Schema.permission(resource.Type, name); ok {
		return snapshot.evaluateRewrite(request, resource, permission.Rewrite, depth, limit, visited)
	}
	if _, ok := snapshot.Schema.relation(resource.Type, name); !ok {
		return nil, depth, false, ErrInvalid
	}
	return snapshot.evaluateDirect(request, resource, name, depth, limit, visited)
}

func (snapshot Snapshot) evaluateDirect(request CheckRequest, resource Object, relation string, depth, limit int, visited map[string]bool) ([]Tuple, int, bool, error) {
	maximum := depth
	for _, tuple := range snapshot.Tuples {
		if trim(tuple.TenantID) != request.TenantID || trim(tuple.Resource.Type) != resource.Type || trim(tuple.Resource.ID) != resource.ID || trim(tuple.Relation) != relation {
			continue
		}
		if err := snapshot.Schema.ValidateTuple(tuple); err != nil {
			return nil, maximum, false, err
		}
		allowed, err := evaluateTupleCaveat(snapshot.Schema, tuple, request.Context)
		if err != nil {
			return nil, maximum, false, err
		}
		if !allowed {
			continue
		}
		if tuple.SubjectRelation == "" {
			if trim(tuple.Subject.Type) == request.Subject.Type && trim(tuple.Subject.ID) == request.Subject.ID {
				return []Tuple{tuple}, depth + 1, true, nil
			}
			continue
		}
		nested := Object{Type: trim(tuple.Subject.Type), ID: trim(tuple.Subject.ID)}
		proof, nestedDepth, ok, err := snapshot.evaluate(request, nested, trim(tuple.SubjectRelation), depth+1, limit, visited)
		if err != nil {
			return nil, nestedDepth, false, err
		}
		if nestedDepth > maximum {
			maximum = nestedDepth
		}
		if ok {
			return append(proof, tuple), nestedDepth, true, nil
		}
	}
	return nil, maximum, false, nil
}

func (snapshot Snapshot) evaluateRewrite(request CheckRequest, resource Object, rewrite Rewrite, depth, limit int, visited map[string]bool) ([]Tuple, int, bool, error) {
	switch rewrite.Kind {
	case RewriteRelation, RewriteComputed:
		return snapshot.evaluate(request, resource, rewrite.Relation, depth+1, limit, visited)
	case RewriteTupleToUserset:
		maximum := depth
		for _, tuple := range snapshot.Tuples {
			if tuple.TenantID != request.TenantID || tuple.Resource != resource || tuple.Relation != rewrite.TuplesetRelation || tuple.SubjectRelation != "" {
				continue
			}
			allowed, err := evaluateTupleCaveat(snapshot.Schema, tuple, request.Context)
			if err != nil {
				return nil, maximum, false, err
			}
			if !allowed {
				continue
			}
			proof, nestedDepth, ok, err := snapshot.evaluate(request, Object{Type: tuple.Subject.Type, ID: tuple.Subject.ID}, rewrite.ComputedRelation, depth+1, limit, visited)
			if err != nil {
				return nil, nestedDepth, false, err
			}
			if nestedDepth > maximum {
				maximum = nestedDepth
			}
			if ok {
				return append(proof, tuple), nestedDepth, true, nil
			}
		}
		return nil, maximum, false, nil
	case RewriteUnion:
		maximum := depth
		for _, child := range rewrite.Children {
			proof, childDepth, ok, err := snapshot.evaluateRewrite(request, resource, child, depth+1, limit, visited)
			if err != nil {
				return nil, childDepth, false, err
			}
			if childDepth > maximum {
				maximum = childDepth
			}
			if ok {
				return proof, childDepth, true, nil
			}
		}
		return nil, maximum, false, nil
	case RewriteIntersection:
		var proof []Tuple
		maximum := depth
		for _, child := range rewrite.Children {
			childProof, childDepth, ok, err := snapshot.evaluateRewrite(request, resource, child, depth+1, limit, visited)
			if err != nil || !ok {
				return nil, childDepth, false, err
			}
			proof = append(proof, childProof...)
			if childDepth > maximum {
				maximum = childDepth
			}
		}
		return proof, maximum, true, nil
	case RewriteExclusion:
		baseProof, baseDepth, base, err := snapshot.evaluateRewrite(request, resource, rewrite.Children[0], depth+1, limit, visited)
		if err != nil || !base {
			return nil, baseDepth, false, err
		}
		_, excludedDepth, excluded, err := snapshot.evaluateRewrite(request, resource, rewrite.Children[1], depth+1, limit, visited)
		if err != nil || excluded {
			return nil, max(baseDepth, excludedDepth), false, err
		}
		return baseProof, max(baseDepth, excludedDepth), true, nil
	}
	return nil, depth, false, ErrInvalid
}

func evaluateTupleCaveat(schema *Schema, tuple Tuple, context map[string]any) (bool, error) {
	if trim(tuple.Caveat) == "" {
		return true, nil
	}
	if schema == nil {
		return false, fmt.Errorf("%w: caveat requires schema", ErrInvalid)
	}
	caveat, ok := schema.caveat(tuple.Caveat)
	if !ok {
		return false, fmt.Errorf("%w: unknown caveat", ErrInvalid)
	}
	for _, condition := range caveat.Conditions {
		value, exists := context[condition.Key]
		if condition.Operator == ConditionExists {
			if !exists {
				return false, nil
			}
			continue
		}
		if !exists {
			return false, nil
		}
		matched := false
		switch condition.Type {
		case ConditionString:
			actual, typed := value.(string)
			if !typed {
				return false, nil
			}
			matched = condition.Operator == ConditionEqual && actual == condition.StringValue || condition.Operator == ConditionNotEqual && actual != condition.StringValue || condition.Operator == ConditionIn && slices.Contains(normalizedConditionStrings(condition.StringValues), actual)
		case ConditionNumber:
			actual, typed := relationshipNumber(value)
			if !typed {
				return false, nil
			}
			matched = condition.Operator == ConditionEqual && actual == condition.NumberValue || condition.Operator == ConditionNotEqual && actual != condition.NumberValue
		case ConditionBool:
			actual, typed := value.(bool)
			if !typed {
				return false, nil
			}
			matched = condition.Operator == ConditionEqual && actual == condition.BoolValue || condition.Operator == ConditionNotEqual && actual != condition.BoolValue
		}
		if !matched {
			return false, nil
		}
	}
	return true, nil
}

func relationshipNumber(value any) (float64, bool) {
	switch typed := value.(type) {
	case int:
		return float64(typed), true
	case int64:
		return float64(typed), true
	case uint64:
		return float64(typed), true
	case float64:
		return typed, true
	}
	return 0, false
}
