package grant

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

type fakeExpander map[string][]string

func (f fakeExpander) Expand(codes ...string) ([]string, error) {
	set := map[string]struct{}{}
	for _, code := range codes {
		set[code] = struct{}{}
		for _, dependency := range f[code] {
			set[dependency] = struct{}{}
		}
	}
	return setKeys(set), nil
}

func TestMemoryStoreEffectivePermissions(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	must(t, store.PutRole(ctx, Role{ID: "reader", TenantID: "t1", Name: "Reader"}))
	must(t, store.PutRole(ctx, Role{ID: "manager", TenantID: "t1", Name: "Manager", ParentIDs: []string{"reader"}}))
	must(t, store.AttachPermission(ctx, RolePermission{TenantID: "t1", RoleID: "reader", Permission: "order:read"}))
	must(t, store.AttachPermission(ctx, RolePermission{TenantID: "t1", RoleID: "manager", Permission: "order:cancel"}))
	must(t, store.AssignRole(ctx, SubjectRole{TenantID: "t1", SubjectType: "user", SubjectID: "alice", RoleID: "manager"}))
	must(t, store.GrantSubject(ctx, SubjectGrant{TenantID: "t1", SubjectType: "user", SubjectID: "alice", Permission: "invoice:read"}))

	got, err := store.EffectivePermissions(ctx, "t1", "user", "alice", fakeExpander{
		"order:cancel": {"order:read"},
	})
	must(t, err)
	want := []string{"invoice:read", "order:cancel", "order:read"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("permissions = %v, want %v", got, want)
	}

	otherTenant, err := store.EffectivePermissions(ctx, "t2", "user", "alice", nil)
	must(t, err)
	if len(otherTenant) != 0 {
		t.Fatalf("cross-tenant permissions = %v", otherTenant)
	}
}

func TestMemoryStoreRejectsRoleCycle(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	must(t, store.PutRole(ctx, Role{ID: "a", TenantID: "t1", Name: "A"}))
	must(t, store.PutRole(ctx, Role{ID: "b", TenantID: "t1", Name: "B", ParentIDs: []string{"a"}}))
	if err := store.PutRole(ctx, Role{ID: "a", TenantID: "t1", Name: "A", ParentIDs: []string{"b"}}); !errors.Is(err, ErrRoleCycle) {
		t.Fatalf("error = %v, want ErrRoleCycle", err)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
