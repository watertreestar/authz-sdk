package authz

import (
	"context"
	"testing"
	"time"

	"authz-sdk/authn"
)

type subjectDecisionAuthorizer struct {
	decisions map[string]Decision
	calls     []string
}

func (a *subjectDecisionAuthorizer) Authorize(_ context.Context, subject Subject, _ string, _ Resource) (Decision, error) {
	a.calls = append(a.calls, subject.ID)
	if decision, ok := a.decisions[subject.ID]; ok {
		return decision, nil
	}
	return Decision{Effect: EffectDeny, Reason: "not granted", Source: "test"}, nil
}

func securityForAuthorization(scopes []string) authn.SecurityContext {
	return authn.SecurityContext{
		Principal: authn.Principal{Type: authn.PrincipalUser, ID: "u1", TenantID: "t1"},
		Credential: authn.CredentialContext{
			ScopeBound: true, Scopes: scopes,
			AudienceBound: true, Audience: []string{"orders"},
		},
	}
}

func TestAuthorizationPipelineEnforcesCredentialScope(t *testing.T) {
	base := &subjectDecisionAuthorizer{decisions: map[string]Decision{"u1": {Effect: EffectAllow}}}
	pipeline, err := NewAuthorizationPipeline(base, nil)
	if err != nil {
		t.Fatal(err)
	}

	decision, err := pipeline.AuthorizeSecurity(context.Background(), securityForAuthorization([]string{"order:read"}), "order:cancel", Resource{TenantID: "t1"})
	if err != nil || decision.IsAllowed() || decision.Source != "credential.scope" || len(base.calls) != 0 {
		t.Fatalf("decision=%#v calls=%v err=%v", decision, base.calls, err)
	}

	decision, err = pipeline.AuthorizeSecurity(context.Background(), securityForAuthorization(nil), "order:read", Resource{TenantID: "t1"})
	if err != nil || decision.IsAllowed() || decision.Source != "credential.scope" || len(base.calls) != 0 {
		t.Fatalf("empty bounded scope: decision=%#v calls=%v err=%v", decision, base.calls, err)
	}
}

func TestAuthorizationPipelineIntersectsSubjectAndActor(t *testing.T) {
	actor := authn.Principal{Type: authn.PrincipalService, ID: "gateway", TenantID: "t1"}
	security := securityForAuthorization([]string{"order:read"})
	security.Principal.Actor = &actor
	security.Credential.DelegationID = "delegation-1"

	t.Run("主体允许但代理者拒绝", func(t *testing.T) {
		base := &subjectDecisionAuthorizer{decisions: map[string]Decision{
			"u1":      {Effect: EffectAllow, Source: "subject"},
			"gateway": {Effect: EffectDeny, Reason: "actor policy", Source: "policy"},
		}}
		pipeline, _ := NewAuthorizationPipeline(base, nil)
		decision, err := pipeline.AuthorizeSecurity(context.Background(), security, "order:read", Resource{TenantID: "t1"})
		if err != nil || decision.IsAllowed() || decision.Source != "actor.policy" {
			t.Fatalf("decision=%#v err=%v", decision, err)
		}
	})

	t.Run("代理链缺少委托标识", func(t *testing.T) {
		base := &subjectDecisionAuthorizer{decisions: map[string]Decision{"u1": {Effect: EffectAllow, Source: "subject"}}}
		pipeline, _ := NewAuthorizationPipeline(base, nil)
		withoutDelegation := security.Clone()
		withoutDelegation.Credential.DelegationID = ""
		decision, err := pipeline.AuthorizeSecurity(context.Background(), withoutDelegation, "order:read", Resource{TenantID: "t1"})
		if err != nil || decision.IsAllowed() || decision.Source != "delegation" || len(base.calls) != 1 {
			t.Fatalf("decision=%#v calls=%v err=%v", decision, base.calls, err)
		}
	})

	t.Run("主体和代理者均允许并合并约束", func(t *testing.T) {
		base := &subjectDecisionAuthorizer{decisions: map[string]Decision{
			"u1": {Effect: EffectModify, Source: "subject", Constraints: []Constraint{
				{Kind: "tenant", Attributes: map[string]any{"tenant_id": "t1"}},
			}},
			"gateway": {Effect: EffectAllow, Source: "actor", Constraints: []Constraint{
				{Kind: "fields", Attributes: map[string]any{"deny": []string{"secret"}}},
			}},
		}}
		pipeline, _ := NewAuthorizationPipeline(base, nil)
		decision, err := pipeline.AuthorizeSecurity(context.Background(), security, "order:read", Resource{TenantID: "t1"})
		if err != nil || !decision.IsAllowed() || decision.Effect != EffectModify || len(decision.Constraints) != 2 || len(base.calls) != 2 {
			t.Fatalf("decision=%#v calls=%v err=%v", decision, base.calls, err)
		}
	})
}

func TestAuthorizationPipelineRejectsExpiredAndEmptyAudience(t *testing.T) {
	now := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	base := &subjectDecisionAuthorizer{decisions: map[string]Decision{"u1": {Effect: EffectAllow}}}
	pipeline, _ := NewAuthorizationPipeline(base, nil, WithAuthorizationClock(func() time.Time { return now }))

	expired := securityForAuthorization([]string{"order:read"})
	expired.Credential.ExpiresAt = now
	decision, _ := pipeline.AuthorizeSecurity(context.Background(), expired, "order:read", Resource{TenantID: "t1"})
	if decision.IsAllowed() || decision.Source != "credential" {
		t.Fatalf("expired decision = %#v", decision)
	}

	emptyAudience := securityForAuthorization([]string{"order:read"})
	emptyAudience.Credential.Audience = nil
	decision, _ = pipeline.AuthorizeSecurity(context.Background(), emptyAudience, "order:read", Resource{TenantID: "t1"})
	if decision.IsAllowed() || decision.Source != "credential" {
		t.Fatalf("audience decision = %#v", decision)
	}
}

func TestAuthorizationPipelineCompatibilityExpansionAndBoundaries(t *testing.T) {
	if _, err := NewAuthorizationPipeline(nil, nil); err == nil {
		t.Fatal("nil base authorizer accepted")
	}
	registry := NewRegistry()
	if err := registry.RegisterCapability(Capability{Code: "orders", Name: "订单"}); err != nil {
		t.Fatal(err)
	}
	if err := registry.RegisterPermission(Permission{Code: "order:read", Name: "读取订单", Capability: "orders"}); err != nil {
		t.Fatal(err)
	}
	if err := registry.RegisterPermission(Permission{Code: "order:cancel", Name: "取消订单", Capability: "orders", DependsOn: []string{"order:read"}}); err != nil {
		t.Fatal(err)
	}
	base := &subjectDecisionAuthorizer{decisions: map[string]Decision{"u1": {Effect: EffectAllow, Source: "base"}}}
	pipeline, _ := NewAuthorizationPipeline(base, registry)

	legacy, err := pipeline.Authorize(context.Background(), Subject{Type: SubjectUser, ID: "u1", TenantID: "t1"}, "order:read", Resource{TenantID: "t1"})
	if err != nil || !legacy.IsAllowed() {
		t.Fatalf("legacy decision=%#v err=%v", legacy, err)
	}

	for _, scopes := range [][]string{{"order:cancel"}, {"order:*"}, {"*"}} {
		decision, err := pipeline.AuthorizeSecurity(context.Background(), securityForAuthorization(scopes), "order:read", Resource{TenantID: "t1"})
		if err != nil || !decision.IsAllowed() {
			t.Fatalf("scopes=%v decision=%#v err=%v", scopes, decision, err)
		}
	}

	invalid := securityForAuthorization([]string{"order:read"})
	invalid.Principal.ID = ""
	decision, _ := pipeline.AuthorizeSecurity(context.Background(), invalid, "order:read", Resource{TenantID: "t1"})
	if decision.IsAllowed() || decision.Source != "security" {
		t.Fatalf("invalid security decision=%#v", decision)
	}

	wrongTenant := securityForAuthorization([]string{"order:read"})
	decision, _ = pipeline.AuthorizeSecurity(context.Background(), wrongTenant, "order:read", Resource{TenantID: "t2"})
	if decision.IsAllowed() || decision.Source != "tenant" {
		t.Fatalf("tenant decision=%#v", decision)
	}

	actor := authn.Principal{Type: authn.PrincipalService, ID: "gateway", TenantID: "t2"}
	wrongTenant.Principal.Actor = &actor
	wrongTenant.Credential.DelegationID = "d1"
	decision, _ = pipeline.AuthorizeSecurity(context.Background(), wrongTenant, "order:read", Resource{TenantID: "t1"})
	if decision.IsAllowed() || decision.Source != "actor" {
		t.Fatalf("actor tenant decision=%#v", decision)
	}
}
