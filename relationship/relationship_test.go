package relationship

import (
	"context"
	"testing"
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
