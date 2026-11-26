package accountsystem_test

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/accountsystem"
	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/sdkerr"
	"github.com/watertreestar/authz-sdk/tenant"
)

var testNow = time.Date(2026, 11, 13, 0, 0, 0, 0, time.UTC)

type authenticator struct {
	method authn.AuthMethod
	result authn.AuthResult
}

func (a authenticator) Name() string             { return string(a.method) }
func (a authenticator) Method() authn.AuthMethod { return a.method }
func (a authenticator) Authenticate(context.Context, authn.AuthRequest) authn.AuthResult {
	return a.result
}

func principal(t *testing.T, system, id string) authn.Principal {
	t.Helper()
	subject, err := accountsystem.SubjectID(system, id)
	if err != nil {
		t.Fatal(err)
	}
	return authn.Principal{Type: authn.PrincipalUser, ID: subject, TenantID: "acme"}
}

func security(p authn.Principal) authn.SecurityContext {
	return authn.SecurityContext{Principal: p, Credential: authn.CredentialContext{
		Kind: authn.CredentialBearer, Scopes: []string{"document:read"}, Audience: []string{"api"},
		ExpiresAt: testNow.Add(time.Hour),
		Evidence:  []authn.AuthenticationEvidence{{Method: authn.MethodPassword, Assurance: 1, AuthenticatedAt: testNow}},
	}}
}

func system(t *testing.T, name string, result authn.AuthResult, authorizer core.SecurityAuthorizer) *accountsystem.System {
	t.Helper()
	s, err := accountsystem.New(accountsystem.Config{Name: name,
		Authenticators: []authn.Authenticator{authenticator{authn.MethodBearer, result}},
		Authorizer:     authorizer, Clock: func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestIdentityNamespacesAreUnambiguous(t *testing.T) {
	pairs := [][2]string{{"user", "1001"}, {"admin", "1001"}, {"user", "admin/1001"}, {"user-admin", "1001"}, {"user", `1001:["admin"]`}, {"user", "用户/1001"}}
	seen := map[string]bool{}
	for _, pair := range pairs {
		id, err := accountsystem.SubjectID(pair[0], pair[1])
		if err != nil || seen[id] {
			t.Fatalf("identity collision for %q: %v", pair, err)
		}
		seen[id] = true
		name, local, err := accountsystem.ParseSubjectID(id)
		if err != nil || name != pair[0] || local != pair[1] {
			t.Fatalf("identity changed: %q %q %v", name, local, err)
		}
	}
	for _, name := range []string{"", "Admin", " admin", "user/admin", strings.Repeat("a", 65)} {
		if _, err := accountsystem.SubjectID(name, "1"); err == nil {
			t.Fatalf("accepted noncanonical system %q", name)
		}
	}
	for _, local := range []string{"", " 1", "1 ", "1\x00", string([]byte{0xff})} {
		if _, err := accountsystem.SubjectID("user", local); err == nil {
			t.Fatalf("accepted invalid local ID %q", local)
		}
	}
	for _, value := range []string{
		"1001", "acct:v2:abc", "acct:v1:???",
		"acct:v1:" + base64.RawURLEncoding.EncodeToString([]byte(`["user", "1001"]`)),
		"acct:v1:" + base64.RawURLEncoding.EncodeToString([]byte(`["user","1001","extra"]`)),
	} {
		if _, _, err := accountsystem.ParseSubjectID(value); !errors.Is(err, accountsystem.ErrMismatch) {
			t.Fatalf("accepted malformed or noncanonical ID %q: %v", value, err)
		}
	}
}

func TestCrossSystemCredentialsAreRejectedBeforeAuthenticationSuccess(t *testing.T) {
	user := principal(t, "user", "1001")
	admin := principal(t, "admin", "1001")
	actor := admin.Clone()
	withActor := user.Clone()
	withActor.Actor = &actor
	legacy := user.Clone()
	legacy.ID = "1001"
	service := user.Clone()
	service.Type = authn.PrincipalService
	for name, p := range map[string]authn.Principal{"other system": admin, "other actor": withActor, "legacy id": legacy, "service": service} {
		t.Run(name, func(t *testing.T) {
			s := system(t, "user", authn.AuthenticatedContext(security(p)), nil)
			result := s.Authenticate(context.Background(), authn.AuthRequest{TenantID: "acme"})
			if result.Status != authn.AuthRejected || !errors.Is(result.Err, accountsystem.ErrMismatch) || result.SecurityContext.Principal.ID != "" {
				t.Fatalf("foreign identity accepted or leaked: %+v", result)
			}
			last := result.AuditEvents[len(result.AuditEvents)-1]
			if last.Outcome != audit.OutcomeDenied || last.Code != sdkerr.CodeAuthAccountSystemMismatch || last.Details["account_system"] != "user" {
				t.Fatalf("incorrect final audit: %+v", last)
			}
		})
	}
	cleanup := security(admin)
	cleanup.SessionEffects = []authn.SessionEffect{{Type: authn.SessionEffectRevokeExcess, SessionID: "admin-session"}}
	s := system(t, "user", authn.RejectedContext(authn.ErrExpiredCredentials, cleanup), nil)
	if result := s.Authenticate(context.Background(), authn.AuthRequest{}); len(result.SecurityContext.SessionEffects) != 0 {
		t.Fatal("another system's cleanup effect escaped")
	}
}

func TestAccountSystemsKeepAuthenticationPolicyAndCredentialBoundaries(t *testing.T) {
	ctx := context.Background()
	user := principal(t, "user", "1001")
	sec := security(user)
	sec.CredentialEffects = []authn.CredentialEffect{{Type: authn.CredentialEffectRehashRequired, CredentialID: "password"}}
	s := system(t, "user", authn.AuthenticatedContext(sec), nil)
	request := authn.AuthRequest{TenantID: "acme"}
	result := s.Authenticate(ctx, request)
	if result.Status != authn.AuthAuthenticated || !reflect.DeepEqual(result.SecurityContext, sec) {
		t.Fatalf("same-system credential was changed: %+v", result)
	}
	if id, err := s.LocalID(result.SecurityContext.Principal); id != "1001" || err != nil {
		t.Fatalf("local ID: %q %v", id, err)
	}
	request.TenantID = "other"
	if r := s.Authenticate(ctx, request); !errors.Is(r.Err, authn.ErrTenantBoundary) {
		t.Fatalf("tenant boundary bypassed: %+v", r)
	}
	request.TenantID = "acme"
	request.RequiredAssurance = 2
	if r := s.Authenticate(ctx, request); !errors.Is(r.Err, authn.ErrStepUpRequired) {
		t.Fatalf("step-up bypassed: %+v", r)
	}
	admin := principal(t, "admin", "1001")
	mixed, err := accountsystem.New(accountsystem.Config{Name: "user", Clock: func() time.Time { return testNow },
		Authenticators: []authn.Authenticator{
			authenticator{authn.MethodSession, authn.AuthenticatedContext(security(user))},
			authenticator{authn.MethodBearer, authn.AuthenticatedContext(security(admin))},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if r := mixed.Authenticate(ctx, authn.AuthRequest{TenantID: "acme"}); !errors.Is(r.Err, accountsystem.ErrMismatch) {
		t.Fatalf("mixed-system credentials fell back to success: %+v", r)
	}
}

func TestSameLocalAccountIDDoesNotShareRoles(t *testing.T) {
	ctx := context.Background()
	registry := core.NewRegistry()
	if err := registry.RegisterCapability(core.Capability{Code: "documents", Name: "Documents"}); err != nil {
		t.Fatal(err)
	}
	if err := registry.RegisterPermission(core.Permission{Code: "document:read", Name: "Read documents", Capability: "documents"}); err != nil {
		t.Fatal(err)
	}
	user, admin := principal(t, "user", "1001"), principal(t, "admin", "1001")
	state := tenant.State{
		Tenants:     []tenant.Tenant{{ID: "acme", Status: tenant.StatusActive}},
		Roles:       []tenant.Role{{ID: "reader", TenantID: "acme", Policies: []tenant.Policy{{Permission: "document:read", Effect: tenant.EffectAllow}}}},
		Assignments: []tenant.RoleAssignment{{TenantID: "acme", SubjectType: "user", SubjectID: admin.ID, RoleID: "reader"}},
	}
	evaluator, err := tenant.NewEvaluator(registry)
	if err != nil {
		t.Fatal(err)
	}
	base, err := tenant.NewAuthorizer(evaluator, tenant.StateProviderFunc(func(context.Context, string) (tenant.State, error) { return state, nil }))
	if err != nil {
		t.Fatal(err)
	}
	pipeline, err := core.NewAuthorizationPipeline(base, registry, core.WithAuthorizationClock(func() time.Time { return testNow }))
	if err != nil {
		t.Fatal(err)
	}
	users := system(t, "user", authn.AuthenticatedContext(security(user)), pipeline)
	admins := system(t, "admin", authn.AuthenticatedContext(security(admin)), pipeline)
	target := resource.Resource{Kind: "document", ID: "doc1", TenantID: "acme", AppID: "api"}
	for _, tc := range []struct {
		name     string
		system   *accountsystem.System
		security authn.SecurityContext
		allowed  bool
	}{
		{"admin has role", admins, security(admin), true},
		{"same local ID has no role", users, security(user), false},
		{"direct cross-system call", users, security(admin), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			decision, err := tc.system.AuthorizeSecurity(ctx, tc.security, "document:read", target)
			if err != nil || decision.Allowed() != tc.allowed {
				t.Fatalf("authorization: %+v %v", decision, err)
			}
		})
	}
	limited := security(admin)
	limited.Credential.Scopes = nil
	if decision, err := admins.AuthorizeSecurity(ctx, limited, "document:read", target); err != nil || decision.Allowed() {
		t.Fatalf("credential scope widened: %+v %v", decision, err)
	}
	withoutPolicy := system(t, "admin", authn.AuthenticatedContext(security(admin)), nil)
	if decision, err := withoutPolicy.AuthorizeSecurity(ctx, security(admin), "document:read", target); !errors.Is(err, sdkerr.ErrInvalidConfiguration) || decision.Allowed() {
		t.Fatal("missing authorization pipeline allowed access")
	}
}

func TestRegistryIsExplicitAndSafeForConcurrentReaders(t *testing.T) {
	users := system(t, "user", authn.NotApplicable(), nil)
	admins := system(t, "admin", authn.NotApplicable(), nil)
	r, err := accountsystem.NewRegistry(users, admins)
	if err != nil {
		t.Fatal(err)
	}
	names := r.Names()
	names[0] = "changed"
	if !reflect.DeepEqual(r.Names(), []string{"admin", "user"}) {
		t.Fatal("registry list exposes mutable state")
	}
	if _, err := r.Get("missing"); !errors.Is(err, accountsystem.ErrNotFound) {
		t.Fatal("unknown system was accepted")
	}
	for _, systems := range [][]*accountsystem.System{nil, {users, users}, {nil}, {new(accountsystem.System)}} {
		if _, err := accountsystem.NewRegistry(systems...); !errors.Is(err, sdkerr.ErrInvalidConfiguration) {
			t.Fatalf("invalid registry accepted: %v", err)
		}
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 100 {
				if got, err := r.Get("user"); got != users || err != nil {
					t.Error("registry read changed")
				}
				_ = r.Names()
			}
		})
	}
	wg.Wait()
}

func FuzzSubjectIdentity(f *testing.F) {
	f.Add("user", "1001")
	f.Add("admin", "用户/1001")
	f.Fuzz(func(t *testing.T, name, local string) {
		id, err := accountsystem.SubjectID(name, local)
		if err != nil {
			return
		}
		n, l, err := accountsystem.ParseSubjectID(id)
		if err != nil || n != name || l != local {
			t.Fatal("subject encoding lost account-system identity")
		}
	})
}
