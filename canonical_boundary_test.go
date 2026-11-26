package authz

import (
	"context"
	"testing"

	"github.com/watertreestar/authz-sdk/authn"
	authorization "github.com/watertreestar/authz-sdk/authz"
	"github.com/watertreestar/authz-sdk/resource"
)

func TestPipelineZeroBoundaryDeniesAndExplicitUnrestrictedAllows(t *testing.T) {
	base := &subjectDecisionAuthorizer{decisions: map[string]authorization.Decision{"u1": {Effect: authorization.EffectAllow}}}
	pipeline, err := NewAuthorizationPipeline(base, nil)
	if err != nil {
		t.Fatal(err)
	}
	security := authn.SecurityContext{Principal: authn.Principal{Type: authn.PrincipalUser, ID: "u1", TenantID: "t1"}}
	target := resource.Resource{TenantID: "t1", AppID: "api", Kind: "order", ID: "1"}
	denied, err := pipeline.AuthorizeSecurity(context.Background(), security, "read", target)
	if err != nil || denied.Allowed() || len(base.calls) != 0 {
		t.Fatal("empty default boundary allowed")
	}
	security.Credential.ScopeUnrestricted = true
	security.Credential.AudienceUnrestricted = true
	allowed, err := pipeline.AuthorizeSecurity(context.Background(), security, "read", target)
	if err != nil || !allowed.Allowed() || len(base.calls) != 1 {
		t.Fatalf("explicit unbounded: %+v %v", allowed, err)
	}
}
