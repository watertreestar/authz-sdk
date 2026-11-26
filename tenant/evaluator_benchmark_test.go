package tenant

import (
	authn "github.com/watertreestar/authz-sdk/authn"
	resourcecore "github.com/watertreestar/authz-sdk/resource"

	"fmt"
	core "github.com/watertreestar/authz-sdk"
	"testing"
)

// Run with: go test ./tenant -run '^$' -bench BenchmarkAuthorize -benchmem
// Separate unrelated-subject scan cost from repeated-role projection cost.
func BenchmarkAuthorize(b *testing.B) {
	for _, size := range []int{10, 1000, 10000} {
		for _, shared := range []bool{false, true} {
			b.Run(fmt.Sprintf("assignments=%d/shared_subject=%v", size, shared), func(b *testing.B) {
				evaluator, err := NewEvaluator(core.NewRegistry())
				if err != nil {
					b.Fatal(err)
				}
				state := State{Tenants: []Tenant{{ID: "acme", Status: StatusActive}}, Roles: []Role{{ID: "reader", TenantID: "acme", Policies: []Policy{{Permission: "report:read", Effect: EffectAllow}}}}}
				for i := 0; i < size; i++ {
					id := fmt.Sprintf("user-%d", i)
					if shared {
						id = "user-0"
					}
					state.Assignments = append(state.Assignments, RoleAssignment{TenantID: "acme", SubjectType: "user", SubjectID: id, RoleID: "reader"})
				}
				subject := authn.Principal{Type: authn.PrincipalUser, ID: "user-0", TenantID: "acme"}
				resource := resourcecore.Resource{TenantID: "acme", ID: "r1"}
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					decision, err := evaluator.Authorize(state, subject, "report:read", resource)
					if err != nil || !decision.Allowed() {
						b.Fatalf("decision=%+v err=%v", decision, err)
					}
				}
			})
		}
	}
}
