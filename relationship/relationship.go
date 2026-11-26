// Package relationship implements a small, persistence-neutral ReBAC snapshot
// evaluator and contracts for adapting an external relationship engine.
package relationship

import (
	"context"
	"fmt"
	"strings"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

type Object struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}
type Subject struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}
type Tuple struct {
	TenantID        string  `json:"tenant_id"`
	Resource        Object  `json:"resource"`
	Relation        string  `json:"relation"`
	Subject         Subject `json:"subject"`
	SubjectRelation string  `json:"subject_relation,omitempty"`
	Caveat          string  `json:"caveat,omitempty"`
}
type CheckRequest struct {
	TenantID string         `json:"tenant_id"`
	Subject  Subject        `json:"subject"`
	Resource Object         `json:"resource"`
	Relation string         `json:"relation"`
	MaxDepth int            `json:"max_depth,omitempty"`
	Context  map[string]any `json:"context,omitempty"`
}
type Decision struct {
	Allowed bool    `json:"allowed"`
	Proof   []Tuple `json:"proof,omitempty"`
	Depth   int     `json:"depth"`
}

var (
	ErrInvalid     = sdkerr.New(sdkerr.CodeRelationshipInvalid, sdkerr.ClassInvalidArgument, "invalid relationship check")
	ErrUnavailable = sdkerr.New(sdkerr.CodeRelationshipUnavailable, sdkerr.ClassUnavailable, "relationship engine unavailable")
	ErrConflict    = sdkerr.New(sdkerr.CodeRelationshipInvalid, sdkerr.ClassConflict, "relationship tuple conflict")
)

type Checker interface {
	Check(context.Context, CheckRequest) (Decision, error)
}
type BatchChecker interface {
	CheckBatch(context.Context, []CheckRequest) ([]Decision, error)
}
type Snapshot struct {
	Tuples          []Tuple `json:"tuples"`
	DefaultMaxDepth int     `json:"default_max_depth"`
	Schema          *Schema `json:"schema,omitempty"`
}

func (s Snapshot) Check(_ context.Context, r CheckRequest) (Decision, error) {
	r.TenantID, r.Subject.Type, r.Subject.ID, r.Resource.Type, r.Resource.ID, r.Relation = trim(r.TenantID), trim(r.Subject.Type), trim(r.Subject.ID), trim(r.Resource.Type), trim(r.Resource.ID), trim(r.Relation)
	if r.TenantID == "" || r.Subject.Type == "" || r.Subject.ID == "" || r.Resource.Type == "" || r.Resource.ID == "" || r.Relation == "" {
		return Decision{}, ErrInvalid
	}
	limit := r.MaxDepth
	if limit == 0 {
		limit = s.DefaultMaxDepth
	}
	if limit == 0 {
		limit = 8
	}
	if limit < 1 || limit > 64 {
		return Decision{}, ErrInvalid
	}
	if s.Schema != nil {
		if err := s.Schema.Validate(); err != nil || s.Schema.TenantID != r.TenantID || !s.Schema.hasName(r.Resource.Type, r.Relation) {
			return Decision{}, ErrInvalid
		}
		proof, depth, ok, err := s.evaluate(r, r.Resource, r.Relation, 0, limit, map[string]bool{})
		if err != nil {
			return Decision{}, err
		}
		return Decision{Allowed: ok, Proof: proof, Depth: depth}, nil
	}
	proof, depth, ok := s.walk(r.TenantID, r.Subject, r.Resource, r.Relation, 0, limit, map[string]bool{})
	return Decision{Allowed: ok, Proof: proof, Depth: depth}, nil
}
func (s Snapshot) CheckBatch(ctx context.Context, requests []CheckRequest) ([]Decision, error) {
	out := make([]Decision, len(requests))
	for i, r := range requests {
		decision, err := s.Check(ctx, r)
		if err != nil {
			return nil, fmt.Errorf("relationship check %d: %w", i, err)
		}
		out[i] = decision
	}
	return out, nil
}
func (s Snapshot) walk(tenant string, subject Subject, resource Object, relation string, depth, limit int, visited map[string]bool) ([]Tuple, int, bool) {
	if depth >= limit {
		return nil, depth, false
	}
	key := tenant + "\x00" + resource.Type + "\x00" + resource.ID + "\x00" + relation
	if visited[key] {
		return nil, depth, false
	}
	visited[key] = true
	defer delete(visited, key)
	max := depth
	for _, tuple := range s.Tuples {
		if trim(tuple.TenantID) != tenant || trim(tuple.Resource.Type) != resource.Type || trim(tuple.Resource.ID) != resource.ID || trim(tuple.Relation) != relation {
			continue
		}
		if ok, err := evaluateTupleCaveat(nil, tuple, nil); err != nil || !ok {
			continue
		}
		if tuple.SubjectRelation == "" {
			if trim(tuple.Subject.Type) == subject.Type && trim(tuple.Subject.ID) == subject.ID {
				return []Tuple{tuple}, depth + 1, true
			}
			continue
		}
		nested := Object{Type: trim(tuple.Subject.Type), ID: trim(tuple.Subject.ID)}
		proof, nestedDepth, ok := s.walk(tenant, subject, nested, trim(tuple.SubjectRelation), depth+1, limit, visited)
		if nestedDepth > max {
			max = nestedDepth
		}
		if ok {
			return append(proof, tuple), nestedDepth, true
		}
	}
	return nil, max, false
}
func trim(v string) string { return strings.TrimSpace(v) }
