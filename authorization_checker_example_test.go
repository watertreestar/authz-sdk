package authz_test

import (
	"context"
	"fmt"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	authorization "github.com/watertreestar/authz-sdk/authz"
	"github.com/watertreestar/authz-sdk/resource"
)

type examplePermissionBackend struct{}

func (examplePermissionBackend) Authorize(_ context.Context, _ authn.Principal, permission string, _ resource.Resource) (authorization.Decision, error) {
	switch permission {
	case "document.read":
		return authorization.Decision{Effect: authorization.EffectModify, Constraints: []authorization.Constraint{authorization.FieldAllow("id", "title"), authorization.Limit(10)}}, nil
	case "document.own":
		return authorization.Allow("owned document", "example"), nil
	default:
		return authorization.Deny("not granted", "example"), nil
	}
}

func ExampleAuthorizationChecker() {
	// Replace the example backend with the application's real role/data policy.
	pipeline, err := core.NewAuthorizationPipeline(examplePermissionBackend{}, nil)
	if err != nil {
		panic(err)
	}
	checker, err := core.NewAuthorizationChecker(core.AuthorizationCheckerConfig{Authorizer: pipeline})
	if err != nil {
		panic(err)
	}
	security := authn.SecurityContext{Principal: authn.Principal{Type: authn.PrincipalUser, ID: "user-1", TenantID: "tenant"}, Credential: authn.CredentialContext{Scopes: []string{"document.read", "document.own"}, Audience: []string{"docs"}}}
	target := resource.Resource{TenantID: "tenant", AppID: "docs", Kind: "document", ID: "42"}
	expression := core.AllOf(core.PermissionCheck("document.read"), core.AnyOf(core.PermissionCheck("document.own"), core.PermissionCheck("document.admin")))
	decision, err := checker.Authorize(context.Background(), security, target, expression)
	if err != nil {
		panic(err)
	}
	plan, err := decision.EnforcementPlan()
	if err != nil {
		panic(err)
	}
	fmt.Println(decision.Effect, plan.Limit, plan.FieldAllow)
	// Repository must enforce plan before returning document data.
	batch, err := checker.AuthorizeBatch(context.Background(), security, []core.AuthorizationQuery{
		{ID: "preview", Resource: target, Expression: core.PermissionCheck("document.read")},
		{ID: "delete", Resource: target, Expression: core.PermissionCheck("document.delete")},
	})
	if err != nil {
		panic(err)
	}
	for _, result := range batch.Results {
		fmt.Println(result.ID, result.Allowed())
	}
	// Output:
	// modify 10 [id title]
	// preview true
	// delete false
}
