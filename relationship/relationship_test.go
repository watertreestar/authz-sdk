package relationship

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
)

func TestDirectUsersetAndTenantBoundary(t *testing.T) {
	snapshot := Snapshot{Tuples: []Tuple{
		{TenantID: "t", Resource: Object{Type: "group", ID: "editors"}, Relation: "member", Subject: Subject{Type: "user", ID: "alice"}},
		{TenantID: "t", Resource: Object{Type: "document", ID: "d1"}, Relation: "viewer", Subject: Subject{Type: "group", ID: "editors"}, SubjectRelation: "member"},
		{TenantID: "other", Resource: Object{Type: "document", ID: "d1"}, Relation: "viewer", Subject: Subject{Type: "user", ID: "bob"}},
	}}
	decision, err := snapshot.Check(context.Background(), CheckRequest{TenantID: "t", Subject: Subject{Type: "user", ID: "alice"}, Resource: Object{Type: "document", ID: "d1"}, Relation: "viewer"})
	if err != nil || !decision.Allowed || len(decision.Proof) != 2 {
		t.Fatalf("decision=%+v err=%v", decision, err)
	}
	decision, err = snapshot.Check(context.Background(), CheckRequest{TenantID: "t", Subject: Subject{Type: "user", ID: "bob"}, Resource: Object{Type: "document", ID: "d1"}, Relation: "viewer"})
	if err != nil || decision.Allowed {
		t.Fatalf("decision=%+v err=%v", decision, err)
	}
}

func TestSchemaRewritesCaveatsAndProofs(t *testing.T) {
	schema := testSchema()
	if err := schema.Validate(); err != nil {
		t.Fatal(err)
	}
	tuples := []Tuple{
		{TenantID: "t", Resource: Object{Type: "group", ID: "editors"}, Relation: "member", Subject: Subject{Type: "user", ID: "alice"}},
		{TenantID: "t", Resource: Object{Type: "document", ID: "d1"}, Relation: "viewer", Subject: Subject{Type: "group", ID: "editors"}, SubjectRelation: "member"},
		{TenantID: "t", Resource: Object{Type: "document", ID: "d1"}, Relation: "editor", Subject: Subject{Type: "user", ID: "alice"}},
		{TenantID: "t", Resource: Object{Type: "document", ID: "d1"}, Relation: "viewer", Subject: Subject{Type: "user", ID: "bob"}},
		{TenantID: "t", Resource: Object{Type: "document", ID: "d1"}, Relation: "banned", Subject: Subject{Type: "user", ID: "bob"}},
		{TenantID: "t", Resource: Object{Type: "document", ID: "d2"}, Relation: "parent", Subject: Subject{Type: "group", ID: "editors"}},
		{TenantID: "t", Resource: Object{Type: "document", ID: "d1"}, Relation: "viewer", Subject: Subject{Type: "user", ID: "charlie"}, Caveat: "corporate_network"},
		{TenantID: "t", Resource: Object{Type: "document", ID: "d3"}, Relation: "viewer", Subject: Subject{Type: "user", ID: "dave"}, Caveat: "high_trust"},
	}
	snapshot := Snapshot{Schema: &schema, Tuples: tuples, DefaultMaxDepth: 10}
	checks := []struct {
		subject, document, permission string
		context                       map[string]any
		allowed                       bool
	}{
		{"alice", "d1", "view", nil, true},
		{"alice", "d1", "review", nil, true},
		{"bob", "d1", "safe_view", nil, false},
		{"alice", "d2", "inherited_view", nil, true},
		{"charlie", "d1", "view", map[string]any{"network": "corp"}, true},
		{"charlie", "d1", "view", nil, false},
		{"dave", "d3", "view", map[string]any{"trusted": true, "level": 2}, true},
		{"dave", "d3", "view", map[string]any{"trusted": true, "level": 1}, false},
	}
	for _, check := range checks {
		decision, err := snapshot.Check(context.Background(), CheckRequest{TenantID: "t", Subject: Subject{Type: "user", ID: check.subject}, Resource: Object{Type: "document", ID: check.document}, Relation: check.permission, Context: check.context})
		if err != nil || decision.Allowed != check.allowed {
			t.Fatalf("check=%+v decision=%+v err=%v", check, decision, err)
		}
		if decision.Allowed && len(decision.Proof) == 0 {
			t.Fatalf("allowed decision has no proof: %+v", decision)
		}
	}
	if _, err := snapshot.Check(context.Background(), CheckRequest{TenantID: "other", Subject: Subject{Type: "user", ID: "alice"}, Resource: Object{Type: "document", ID: "d1"}, Relation: "view"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected tenant boundary rejection, got %v", err)
	}
}

func TestTupleMachineValidationAuditAndSnapshot(t *testing.T) {
	now := time.Date(2026, 10, 28, 8, 0, 0, 0, time.UTC)
	machine := NewMachine(func() time.Time { return now })
	schema := testSchema()
	tuple := Tuple{TenantID: "t", Resource: Object{Type: "document", ID: "d"}, Relation: "viewer", Subject: Subject{Type: "user", ID: "u"}}
	state, events, err := machine.AddTuple(State{}, schema, tuple, "admin")
	if err != nil || state.Version != 1 || len(events) != 1 || events[0].Outcome != audit.OutcomeSuccess {
		t.Fatalf("state=%+v events=%+v err=%v", state, events, err)
	}
	if _, events, err = machine.AddTuple(state, schema, tuple, "admin"); !errors.Is(err, ErrConflict) || len(events) != 1 || events[0].Outcome != audit.OutcomeDenied {
		t.Fatalf("events=%+v err=%v", events, err)
	}
	invalid := tuple
	invalid.TenantID = "other"
	if _, _, err = machine.AddTuple(state, schema, invalid, "admin"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected cross-tenant rejection, got %v", err)
	}
	unknownCaveat := tuple
	unknownCaveat.Resource.ID = "other"
	unknownCaveat.Caveat = "unknown"
	if _, _, err = machine.AddTuple(state, schema, unknownCaveat, "admin"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected unknown caveat rejection, got %v", err)
	}
	snapshot, err := machine.Snapshot(state, schema, 8)
	if err != nil {
		t.Fatal(err)
	}
	decision, err := snapshot.Check(context.Background(), CheckRequest{TenantID: "t", Subject: Subject{Type: "user", ID: "u"}, Resource: Object{Type: "document", ID: "d"}, Relation: "viewer"})
	if err != nil || !decision.Allowed {
		t.Fatalf("decision=%+v err=%v", decision, err)
	}
	state, events, err = machine.DeleteTuple(state, schema, tuple, "admin")
	if err != nil || len(state.Tuples) != 0 || events[0].Action != "relationship.tuple_deleted" {
		t.Fatalf("state=%+v events=%+v err=%v", state, events, err)
	}
}

func TestSchemaCycleAndDepthFailClosed(t *testing.T) {
	schema := testSchema()
	snapshot := Snapshot{Schema: &schema, DefaultMaxDepth: 2, Tuples: []Tuple{
		{TenantID: "t", Resource: Object{Type: "group", ID: "a"}, Relation: "member", Subject: Subject{Type: "group", ID: "b"}, SubjectRelation: "member"},
		{TenantID: "t", Resource: Object{Type: "group", ID: "b"}, Relation: "member", Subject: Subject{Type: "group", ID: "a"}, SubjectRelation: "member"},
	}}
	decision, err := snapshot.Check(context.Background(), CheckRequest{TenantID: "t", Subject: Subject{Type: "user", ID: "u"}, Resource: Object{Type: "group", ID: "a"}, Relation: "member"})
	if err != nil || decision.Allowed {
		t.Fatalf("decision=%+v err=%v", decision, err)
	}
}

func TestSchemaAndBatchValidation(t *testing.T) {
	schema := testSchema()
	invalid := schema
	invalid.ObjectTypes = append(invalid.ObjectTypes, ObjectTypeDefinition{Name: "user"})
	if err := invalid.Validate(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected duplicate type rejection, got %v", err)
	}
	invalid = schema
	invalid.Caveats = append(invalid.Caveats, CaveatDefinition{Name: "broken", Conditions: []Condition{{Key: "x", Type: ConditionString, Operator: ConditionIn}}})
	if err := invalid.Validate(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected caveat rejection, got %v", err)
	}
	snapshot := Snapshot{Schema: &schema, Tuples: []Tuple{{TenantID: "t", Resource: Object{Type: "document", ID: "d"}, Relation: "viewer", Subject: Subject{Type: "user", ID: "u"}}}}
	decisions, err := snapshot.CheckBatch(context.Background(), []CheckRequest{{TenantID: "t", Subject: Subject{Type: "user", ID: "u"}, Resource: Object{Type: "document", ID: "d"}, Relation: "view"}})
	if err != nil || len(decisions) != 1 || !decisions[0].Allowed {
		t.Fatalf("decisions=%+v err=%v", decisions, err)
	}
}

func testSchema() Schema {
	return Schema{TenantID: "t", ObjectTypes: []ObjectTypeDefinition{
		{Name: "user"},
		{Name: "group", Relations: []RelationDefinition{{Name: "member", AllowedSubjects: []SubjectType{{Type: "user"}, {Type: "group", Relation: "member"}}}}},
		{Name: "document", Relations: []RelationDefinition{
			{Name: "viewer", AllowedSubjects: []SubjectType{{Type: "user"}, {Type: "group", Relation: "member"}}},
			{Name: "editor", AllowedSubjects: []SubjectType{{Type: "user"}}},
			{Name: "banned", AllowedSubjects: []SubjectType{{Type: "user"}}},
			{Name: "parent", AllowedSubjects: []SubjectType{{Type: "group"}}},
		}, Permissions: []PermissionDefinition{
			{Name: "view", Rewrite: Rewrite{Kind: RewriteUnion, Children: []Rewrite{{Kind: RewriteRelation, Relation: "viewer"}, {Kind: RewriteRelation, Relation: "editor"}}}},
			{Name: "review", Rewrite: Rewrite{Kind: RewriteIntersection, Children: []Rewrite{{Kind: RewriteRelation, Relation: "viewer"}, {Kind: RewriteRelation, Relation: "editor"}}}},
			{Name: "safe_view", Rewrite: Rewrite{Kind: RewriteExclusion, Children: []Rewrite{{Kind: RewriteComputed, Relation: "view"}, {Kind: RewriteRelation, Relation: "banned"}}}},
			{Name: "inherited_view", Rewrite: Rewrite{Kind: RewriteTupleToUserset, TuplesetRelation: "parent", ComputedRelation: "member"}},
		}},
	}, Caveats: []CaveatDefinition{
		{Name: "corporate_network", Conditions: []Condition{{Key: "network", Type: ConditionString, Operator: ConditionIn, StringValues: []string{"corp", "vpn"}}}},
		{Name: "high_trust", Conditions: []Condition{{Key: "trusted", Type: ConditionBool, Operator: ConditionEqual, BoolValue: true}, {Key: "level", Type: ConditionNumber, Operator: ConditionNotEqual, NumberValue: 1}}},
	}}
}

func TestCycleAndDepthProtection(t *testing.T) {
	snapshot := Snapshot{DefaultMaxDepth: 3, Tuples: []Tuple{
		{TenantID: "t", Resource: Object{Type: "group", ID: "a"}, Relation: "member", Subject: Subject{Type: "group", ID: "b"}, SubjectRelation: "member"},
		{TenantID: "t", Resource: Object{Type: "group", ID: "b"}, Relation: "member", Subject: Subject{Type: "group", ID: "a"}, SubjectRelation: "member"},
	}}
	decision, err := snapshot.Check(context.Background(), CheckRequest{TenantID: "t", Subject: Subject{Type: "user", ID: "u"}, Resource: Object{Type: "group", ID: "a"}, Relation: "member"})
	if err != nil || decision.Allowed {
		t.Fatalf("decision=%+v err=%v", decision, err)
	}
}

func TestBatchAndInvalidDepth(t *testing.T) {
	snapshot := Snapshot{Tuples: []Tuple{{TenantID: "t", Resource: Object{Type: "doc", ID: "d"}, Relation: "owner", Subject: Subject{Type: "user", ID: "u"}}}}
	decisions, err := snapshot.CheckBatch(context.Background(), []CheckRequest{{TenantID: "t", Subject: Subject{Type: "user", ID: "u"}, Resource: Object{Type: "doc", ID: "d"}, Relation: "owner"}})
	if err != nil || len(decisions) != 1 || !decisions[0].Allowed {
		t.Fatalf("decisions=%+v err=%v", decisions, err)
	}
	_, err = snapshot.Check(context.Background(), CheckRequest{TenantID: "t", Subject: Subject{Type: "user", ID: "u"}, Resource: Object{Type: "doc", ID: "d"}, Relation: "owner", MaxDepth: 65})
	if err == nil {
		t.Fatal("expected invalid max depth")
	}
}
