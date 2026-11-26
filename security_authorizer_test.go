package authz

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/authn"
	authorization "github.com/watertreestar/authz-sdk/authz"
	"github.com/watertreestar/authz-sdk/relationship"
	resourcecore "github.com/watertreestar/authz-sdk/resource"
)

type subjectDecisionAuthorizer struct {
	decisions   map[string]authorization.Decision
	calls       []string
	permissions []string
}

type delegationValidatorStub struct{ err error }

func (s delegationValidatorStub) EvaluateDelegationAccess(context.Context, string, authn.Principal, authn.Principal, string, resourcecore.Resource) (DelegationAccess, error) {
	return DelegationAccess{Mode: DelegationModeRestricted}, s.err
}

type delegationEvaluatorStub struct {
	delegationValidatorStub
	access DelegationAccess
}

type relationshipCheckerStub struct {
	decisions map[string]relationship.Decision
	err       error
	calls     []relationship.CheckRequest
}

func (s *relationshipCheckerStub) Check(_ context.Context, request relationship.CheckRequest) (relationship.Decision, error) {
	s.calls = append(s.calls, request)
	if s.err != nil {
		return relationship.Decision{}, s.err
	}
	return s.decisions[request.Subject.ID], nil
}

func (s delegationEvaluatorStub) EvaluateDelegationAccess(context.Context, string, authn.Principal, authn.Principal, string, resourcecore.Resource) (DelegationAccess, error) {
	return s.access, s.err
}

func (a *subjectDecisionAuthorizer) Authorize(_ context.Context, subject authn.Principal, permission string, _ resourcecore.Resource) (authorization.Decision, error) {
	a.calls = append(a.calls, subject.ID)
	a.permissions = append(a.permissions, permission)
	if decision, ok := a.decisions[subject.ID]; ok {
		return decision, nil
	}
	return authorization.Decision{Effect: authorization.EffectDeny, Reason: "not granted", Source: "test"}, nil
}

func securityForAuthorization(scopes []string) authn.SecurityContext {
	return authn.SecurityContext{
		Principal: authn.Principal{Type: authn.PrincipalUser, ID: "u1", TenantID: "t1"},
		Credential: authn.CredentialContext{
			ScopeUnrestricted: false, Scopes: scopes,
			AudienceUnrestricted: false, Audience: []string{"orders"},
		},
	}
}

func TestAuthorizationPipelineEnforcesCredentialScope(t *testing.T) {
	base := &subjectDecisionAuthorizer{decisions: map[string]authorization.Decision{"u1": {Effect: authorization.EffectAllow}}}
	pipeline, err := NewAuthorizationPipeline(base, nil)
	if err != nil {
		t.Fatal(err)
	}

	decision, err := pipeline.AuthorizeSecurity(context.Background(), securityForAuthorization([]string{"order:read"}), "order:cancel", resourcecore.Resource{TenantID: "t1", AppID: "orders"})
	if err != nil || decision.Allowed() || decision.Source != "credential.scope" || len(base.calls) != 0 {
		t.Fatalf("decision=%#v calls=%v err=%v", decision, base.calls, err)
	}

	decision, err = pipeline.AuthorizeSecurity(context.Background(), securityForAuthorization(nil), "order:read", resourcecore.Resource{TenantID: "t1", AppID: "orders"})
	if err != nil || decision.Allowed() || decision.Source != "credential.scope" || len(base.calls) != 0 {
		t.Fatalf("empty bounded scope: decision=%#v calls=%v err=%v", decision, base.calls, err)
	}
}

func TestAuthorizationPipelineIntersectsSubjectAndActor(t *testing.T) {
	actor := authn.Principal{Type: authn.PrincipalService, ID: "gateway", TenantID: "t1"}
	security := securityForAuthorization([]string{"order:read"})
	security.Principal.Actor = &actor
	security.Credential.DelegationID = "delegation-1"

	t.Run("主体允许但代理者拒绝", func(t *testing.T) {
		base := &subjectDecisionAuthorizer{decisions: map[string]authorization.Decision{
			"u1":      {Effect: authorization.EffectAllow, Source: "subject"},
			"gateway": {Effect: authorization.EffectDeny, Reason: "actor policy", Source: "policy"},
		}}
		pipeline, _ := NewAuthorizationPipeline(base, nil, WithDelegationAccessEvaluator(delegationValidatorStub{}))
		decision, err := pipeline.AuthorizeSecurity(context.Background(), security, "order:read", resourcecore.Resource{TenantID: "t1", AppID: "orders"})
		if err != nil || decision.Allowed() || decision.Source != "actor.policy" {
			t.Fatalf("decision=%#v err=%v", decision, err)
		}
	})

	t.Run("代理链缺少委托标识", func(t *testing.T) {
		base := &subjectDecisionAuthorizer{decisions: map[string]authorization.Decision{"u1": {Effect: authorization.EffectAllow, Source: "subject"}}}
		pipeline, _ := NewAuthorizationPipeline(base, nil)
		withoutDelegation := security.Clone()
		withoutDelegation.Credential.DelegationID = ""
		decision, err := pipeline.AuthorizeSecurity(context.Background(), withoutDelegation, "order:read", resourcecore.Resource{TenantID: "t1", AppID: "orders"})
		if err != nil || decision.Allowed() || decision.Source != "delegation" || len(base.calls) != 1 {
			t.Fatalf("decision=%#v calls=%v err=%v", decision, base.calls, err)
		}
	})

	t.Run("主体和代理者均允许并合并约束", func(t *testing.T) {
		base := &subjectDecisionAuthorizer{decisions: map[string]authorization.Decision{
			"u1": {Effect: authorization.EffectModify, Source: "subject", Constraints: []authorization.Constraint{
				{Kind: "tenant", Attributes: map[string]any{"tenant_id": "t1"}},
			}},
			"gateway": {Effect: authorization.EffectAllow, Source: "actor", Constraints: []authorization.Constraint{
				authorization.FieldDeny("secret"),
			}},
		}}
		pipeline, _ := NewAuthorizationPipeline(base, nil, WithDelegationAccessEvaluator(delegationValidatorStub{}))
		decision, err := pipeline.AuthorizeSecurity(context.Background(), security, "order:read", resourcecore.Resource{TenantID: "t1", AppID: "orders"})
		if err != nil || !decision.Allowed() || decision.Effect != authorization.EffectModify || len(decision.Constraints) != 2 || len(base.calls) != 2 {
			t.Fatalf("decision=%#v calls=%v err=%v", decision, base.calls, err)
		}
	})
}

func TestAuthorizationPipelineRejectsExpiredAndEmptyAudience(t *testing.T) {
	now := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	base := &subjectDecisionAuthorizer{decisions: map[string]authorization.Decision{"u1": {Effect: authorization.EffectAllow}}}
	pipeline, _ := NewAuthorizationPipeline(base, nil, WithAuthorizationClock(func() time.Time { return now }))

	expired := securityForAuthorization([]string{"order:read"})
	expired.Credential.ExpiresAt = now
	decision, _ := pipeline.AuthorizeSecurity(context.Background(), expired, "order:read", resourcecore.Resource{TenantID: "t1", AppID: "orders"})
	if decision.Allowed() || decision.Source != "credential" {
		t.Fatalf("expired decision = %#v", decision)
	}

	emptyAudience := securityForAuthorization([]string{"order:read"})
	emptyAudience.Credential.Audience = nil
	decision, _ = pipeline.AuthorizeSecurity(context.Background(), emptyAudience, "order:read", resourcecore.Resource{TenantID: "t1", AppID: "orders"})
	if decision.Allowed() || decision.Source != "credential" {
		if decision.Source != "credential.audience" {
			t.Fatalf("audience decision = %#v", decision)
		}
	}
	mismatch := securityForAuthorization([]string{"order:read"})
	decision, _ = pipeline.AuthorizeSecurity(context.Background(), mismatch, "order:read", resourcecore.Resource{TenantID: "t1", AppID: "billing"})
	if decision.Allowed() || decision.Source != "credential.audience" {
		t.Fatalf("mismatch audience decision = %#v", decision)
	}
	decision, _ = pipeline.AuthorizeSecurity(context.Background(), mismatch, "order:read", resourcecore.Resource{TenantID: "t1"})
	if decision.Allowed() || decision.Source != "credential.audience" {
		t.Fatalf("missing audience decision = %#v", decision)
	}
}

func TestAuthorizationPipelineRejectsUnenforceableModifyDecision(t *testing.T) {
	security := securityForAuthorization([]string{"order:read"})
	for _, decision := range []authorization.Decision{
		{Effect: authorization.EffectModify},
		{Effect: authorization.EffectModify, Constraints: []authorization.Constraint{{Kind: "unknown", Attributes: map[string]any{"x": "y"}}}},
	} {
		base := &subjectDecisionAuthorizer{decisions: map[string]authorization.Decision{"u1": decision}}
		pipeline, _ := NewAuthorizationPipeline(base, nil)
		actual, err := pipeline.AuthorizeSecurity(context.Background(), security, "order:read", resourcecore.Resource{TenantID: "t1", AppID: "orders"})
		if err != nil || actual.Allowed() || actual.Source != "constraint" {
			t.Fatalf("decision=%#v err=%v", actual, err)
		}
	}
}

func TestAuthorizationPipelineAcceptsExplicitConstraintExtension(t *testing.T) {
	registry, err := authorization.NewConstraintRegistry("business_filter")
	if err != nil {
		t.Fatal(err)
	}
	base := &subjectDecisionAuthorizer{decisions: map[string]authorization.Decision{"u1": {Effect: authorization.EffectModify, Constraints: []authorization.Constraint{{Kind: "business_filter", Attributes: map[string]any{"expression": "active"}}}}}}
	pipeline, _ := NewAuthorizationPipeline(base, nil, WithAuthorizationConstraintRegistry(registry))
	decision, err := pipeline.AuthorizeSecurity(context.Background(), securityForAuthorization([]string{"order:read"}), "order:read", resourcecore.Resource{TenantID: "t1", AppID: "orders"})
	if err != nil || !decision.Allowed() || !decision.RequiresEnforcement() || len(decision.Constraints) != 1 {
		t.Fatalf("decision=%#v err=%v", decision, err)
	}
}

func TestAuthorizationPipelineExpansionAndBoundaries(t *testing.T) {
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
	base := &subjectDecisionAuthorizer{decisions: map[string]authorization.Decision{"u1": {Effect: authorization.EffectAllow, Source: "base"}}}
	pipeline, _ := NewAuthorizationPipeline(base, registry)
	var _ SecurityAuthorizer = pipeline
	if _, ok := any(pipeline).(Authorizer); ok {
		t.Fatal("pipeline must expose only the SecurityAuthorizer protocol")
	}

	for _, scopes := range [][]string{{"order:cancel"}, {"order:*"}, {"*"}} {
		decision, err := pipeline.AuthorizeSecurity(context.Background(), securityForAuthorization(scopes), "order:read", resourcecore.Resource{TenantID: "t1", AppID: "orders"})
		if err != nil || !decision.Allowed() {
			t.Fatalf("scopes=%v decision=%#v err=%v", scopes, decision, err)
		}
	}

	invalid := securityForAuthorization([]string{"order:read"})
	invalid.Principal.ID = ""
	decision, _ := pipeline.AuthorizeSecurity(context.Background(), invalid, "order:read", resourcecore.Resource{TenantID: "t1", AppID: "orders"})
	if decision.Allowed() || decision.Source != "security" {
		t.Fatalf("invalid security decision=%#v", decision)
	}

	wrongTenant := securityForAuthorization([]string{"order:read"})
	decision, _ = pipeline.AuthorizeSecurity(context.Background(), wrongTenant, "order:read", resourcecore.Resource{TenantID: "t2", AppID: "orders"})
	if decision.Allowed() || decision.Source != "tenant" {
		t.Fatalf("tenant decision=%#v", decision)
	}

	actor := authn.Principal{Type: authn.PrincipalService, ID: "gateway", TenantID: "t2"}
	wrongTenant.Principal.Actor = &actor
	wrongTenant.Credential.DelegationID = "d1"
	pipeline, _ = NewAuthorizationPipeline(base, registry, WithDelegationAccessEvaluator(delegationValidatorStub{}))
	decision, _ = pipeline.AuthorizeSecurity(context.Background(), wrongTenant, "order:read", resourcecore.Resource{TenantID: "t1", AppID: "orders"})
	if decision.Allowed() || decision.Source != "actor" {
		t.Fatalf("actor tenant decision=%#v", decision)
	}
}

func TestAuthorizationPipelineRejectsActorWithoutDelegationValidator(t *testing.T) {
	actor := authn.Principal{Type: authn.PrincipalService, ID: "gateway", TenantID: "t1"}
	security := securityForAuthorization([]string{"order:read"})
	security.Principal.Actor = &actor
	security.Credential.DelegationID = "d1"
	base := &subjectDecisionAuthorizer{decisions: map[string]authorization.Decision{
		"u1":      {Effect: authorization.EffectAllow, Source: "subject"},
		"gateway": {Effect: authorization.EffectAllow, Source: "actor"},
	}}
	pipeline, _ := NewAuthorizationPipeline(base, nil)
	decision, err := pipeline.AuthorizeSecurity(context.Background(), security, "order:read", resourcecore.Resource{TenantID: "t1", AppID: "orders"})
	if err != nil || decision.Allowed() || decision.Source != "delegation.validator" || len(base.calls) != 1 {
		t.Fatalf("decision=%#v calls=%v err=%v", decision, base.calls, err)
	}
}

func TestAuthorizationPipelineImpersonationUsesDedicatedActorPermission(t *testing.T) {
	now := time.Date(2026, 10, 27, 8, 0, 0, 0, time.UTC)
	actor := authn.Principal{Type: authn.PrincipalService, ID: "admin", TenantID: "t1"}
	security := securityForAuthorization([]string{"order:read"})
	security.Principal.Actor = &actor
	security.Credential.DelegationID = "d1"
	security.Credential.Evidence = []authn.AuthenticationEvidence{{Method: authn.MethodTOTP, Assurance: 2, AuthenticatedAt: now}}
	base := &subjectDecisionAuthorizer{decisions: map[string]authorization.Decision{
		"u1":    {Effect: authorization.EffectAllow, Source: "subject"},
		"admin": {Effect: authorization.EffectAllow, Source: "actor"},
	}}
	validator := delegationEvaluatorStub{access: DelegationAccess{Mode: DelegationModeImpersonation, MinimumAssurance: 2, MaximumAuthenticationAge: time.Minute}}
	pipeline, _ := NewAuthorizationPipeline(base, nil, WithDelegationAccessEvaluator(validator), WithAuthorizationClock(func() time.Time { return now }))
	decision, err := pipeline.AuthorizeSecurity(context.Background(), security, "order:read", resourcecore.Resource{TenantID: "t1", AppID: "orders"})
	if err != nil || !decision.Allowed() || len(base.permissions) != 2 || base.permissions[1] != "iam:impersonate" {
		t.Fatalf("decision=%#v permissions=%v err=%v", decision, base.permissions, err)
	}
}

func TestAuthorizationPipelineComposesSelectorsAndRelationships(t *testing.T) {
	base := &subjectDecisionAuthorizer{decisions: map[string]authorization.Decision{"u1": {Effect: authorization.EffectAllow, Source: "rbac"}}}
	proof := relationship.Tuple{TenantID: "t1", Resource: relationship.Object{Type: "order", ID: "o1"}, Relation: "viewer", Subject: relationship.Subject{Type: "user", ID: "u1"}}
	checker := &relationshipCheckerStub{decisions: map[string]relationship.Decision{"u1": {Allowed: true, Proof: []relationship.Tuple{proof}}}}
	mapper := func(subject authn.Principal, _ string, target resourcecore.Resource) (relationship.CheckRequest, error) {
		return relationship.CheckRequest{TenantID: subject.TenantID, Subject: relationship.Subject{Type: string(subject.Type), ID: subject.ID}, Resource: relationship.Object{Type: target.Kind, ID: target.ID}, Relation: "viewer"}, nil
	}
	selectors := func(authn.Principal, string, resourcecore.Resource) ([]resourcecore.Selector, error) {
		return []resourcecore.Selector{
			{TenantIDs: []string{"t1"}, AppIDs: []string{"orders"}},
			{Kinds: []string{"order"}, ProjectIDs: []string{"p1"}, IDs: []string{"o1"}},
		}, nil
	}
	pipeline, err := NewAuthorizationPipeline(base, nil, WithRelationshipChecker(checker, mapper), WithResourceSelectorResolver(selectors))
	if err != nil {
		t.Fatal(err)
	}
	decision, err := pipeline.AuthorizeSecurity(context.Background(), securityForAuthorization([]string{"order:read"}), "order:read", resourcecore.Resource{TenantID: "t1", AppID: "orders", Kind: "order", ProjectID: "p1", ID: "o1"})
	if err != nil || !decision.Allowed() || len(decision.RelationshipProof) != 1 || decision.Source != "rbac+resource.selector+relationship" || len(decision.AuditEvents) != 1 || decision.AuditEvents[0].Details["relationship_proof_count"] != "1" {
		t.Fatalf("decision=%#v err=%v", decision, err)
	}
}

func TestAuthorizationPipelineExtensionsFailClosed(t *testing.T) {
	base := &subjectDecisionAuthorizer{decisions: map[string]authorization.Decision{"u1": {Effect: authorization.EffectAllow, Source: "base"}}}
	mapper := func(subject authn.Principal, _ string, target resourcecore.Resource) (relationship.CheckRequest, error) {
		return relationship.CheckRequest{TenantID: subject.TenantID, Subject: relationship.Subject{Type: string(subject.Type), ID: subject.ID}, Resource: relationship.Object{Type: target.Kind, ID: target.ID}, Relation: "viewer"}, nil
	}
	request := resourcecore.Resource{TenantID: "t1", AppID: "orders", Kind: "order", ProjectID: "p1", ID: "o1"}

	t.Run("selector deny", func(t *testing.T) {
		pipeline, _ := NewAuthorizationPipeline(base, nil, WithResourceSelectorResolver(func(authn.Principal, string, resourcecore.Resource) ([]resourcecore.Selector, error) {
			return []resourcecore.Selector{{ProjectIDs: []string{"other"}}}, nil
		}))
		decision, err := pipeline.AuthorizeSecurity(context.Background(), securityForAuthorization([]string{"order:read"}), "order:read", request)
		if err != nil || decision.Allowed() || decision.Source != "resource.selector" {
			t.Fatalf("decision=%#v err=%v", decision, err)
		}
	})

	t.Run("checker unavailable", func(t *testing.T) {
		checker := &relationshipCheckerStub{err: relationship.ErrUnavailable}
		pipeline, _ := NewAuthorizationPipeline(base, nil, WithRelationshipChecker(checker, mapper))
		decision, err := pipeline.AuthorizeSecurity(context.Background(), securityForAuthorization([]string{"order:read"}), "order:read", request)
		if !errors.Is(err, relationship.ErrUnavailable) || decision.Allowed() || decision.Source != "relationship" || decision.AuditEvents[0].Outcome != "failure" {
			t.Fatalf("decision=%#v err=%v", decision, err)
		}
	})

	t.Run("mapping boundary", func(t *testing.T) {
		checker := &relationshipCheckerStub{}
		badMapper := func(subject authn.Principal, permission string, target resourcecore.Resource) (relationship.CheckRequest, error) {
			mapped, _ := mapper(subject, permission, target)
			mapped.Subject.ID = "other"
			return mapped, nil
		}
		pipeline, _ := NewAuthorizationPipeline(base, nil, WithRelationshipChecker(checker, badMapper))
		decision, err := pipeline.AuthorizeSecurity(context.Background(), securityForAuthorization([]string{"order:read"}), "order:read", request)
		if !errors.Is(err, relationship.ErrInvalid) || decision.Allowed() || decision.Source != "relationship.mapper" || len(checker.calls) != 0 {
			t.Fatalf("decision=%#v calls=%v err=%v", decision, checker.calls, err)
		}
	})

	if _, err := NewAuthorizationPipeline(base, nil, WithRelationshipChecker(&relationshipCheckerStub{}, nil)); err == nil {
		t.Fatal("checker without mapper accepted")
	}
}

func TestAuthorizationPipelineChecksSubjectAndDelegatedActorRelationships(t *testing.T) {
	actor := authn.Principal{Type: authn.PrincipalService, ID: "gateway", TenantID: "t1"}
	security := securityForAuthorization([]string{"order:read"})
	security.Principal.Actor = &actor
	security.Credential.DelegationID = "d1"
	base := &subjectDecisionAuthorizer{decisions: map[string]authorization.Decision{"u1": {Effect: authorization.EffectAllow, Source: "subject"}, "gateway": {Effect: authorization.EffectAllow, Source: "actor"}}}
	checker := &relationshipCheckerStub{decisions: map[string]relationship.Decision{"u1": {Allowed: true}, "gateway": {Allowed: false}}}
	mapper := func(subject authn.Principal, _ string, target resourcecore.Resource) (relationship.CheckRequest, error) {
		return relationship.CheckRequest{TenantID: subject.TenantID, Subject: relationship.Subject{Type: string(subject.Type), ID: subject.ID}, Resource: relationship.Object{Type: target.Kind, ID: target.ID}, Relation: "viewer"}, nil
	}
	pipeline, _ := NewAuthorizationPipeline(base, nil, WithDelegationAccessEvaluator(delegationValidatorStub{}), WithRelationshipChecker(checker, mapper))
	decision, err := pipeline.AuthorizeSecurity(context.Background(), security, "order:read", resourcecore.Resource{TenantID: "t1", AppID: "orders", Kind: "order", ID: "o1"})
	if err != nil || decision.Allowed() || decision.Source != "actor.relationship" || len(checker.calls) != 2 {
		t.Fatalf("decision=%#v calls=%#v err=%v", decision, checker.calls, err)
	}
}
