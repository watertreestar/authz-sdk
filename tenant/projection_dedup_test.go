package tenant

import (
	core "github.com/watertreestar/authz-sdk"
	"testing"
	"time"
)

func TestRoleProjectionDedupIsRequestLocal(t *testing.T) {
	now := time.Unix(1700000000, 0)
	evaluator, err := NewEvaluator(core.NewRegistry(), WithEvaluationClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	state := State{Tenants: []Tenant{{ID: "acme", Status: StatusActive}}, Roles: []Role{{ID: "reader", TenantID: "acme", Policies: []Policy{{Permission: "read", Effect: EffectAllow}}}}, Assignments: []RoleAssignment{
		{TenantID: "acme", SubjectType: "user", SubjectID: "alice", RoleID: "reader", ExpiresAt: now},
		{TenantID: "acme", SubjectType: "user", SubjectID: "alice", RoleID: "reader", ExpiresAt: now.Add(time.Minute)},
		{TenantID: "acme", SubjectType: "user", SubjectID: "alice", RoleID: "reader", ProjectID: "p1"},
	}}
	state.Projects = []Project{{ID: "p1", TenantID: "acme", Status: StatusActive}}
	effective, err := evaluator.EffectiveSubject(state, "acme", "p1", "user", "alice")
	if err != nil || len(effective.Policies) != 1 {
		t.Fatalf("effective=%+v err=%v", effective, err)
	}
	// A later request must see expiry; project-only grant cannot leak to tenant scope.
	now = now.Add(2 * time.Minute)
	effective, err = evaluator.EffectiveSubject(state, "acme", "", "user", "alice")
	if err != nil || len(effective.Policies) != 0 {
		t.Fatalf("stale projection=%+v err=%v", effective, err)
	}
	// Same snapshot version, changed facts: there is intentionally no global cache.
	state.Roles[0].Policies[0].Effect = EffectDeny
	effective, err = evaluator.EffectiveSubject(state, "acme", "p1", "user", "alice")
	if err != nil || len(effective.Policies) != 1 || effective.Policies[0].Effect != EffectDeny {
		t.Fatalf("cached role=%+v err=%v", effective, err)
	}
}
