package httpauth

import (
	"context"
	"github.com/watertreestar/authz-sdk/authn"
	authorization "github.com/watertreestar/authz-sdk/authz"
	"testing"
)

func TestSecurityContextIsolation(t *testing.T) {
	original := authn.SecurityContext{
		Principal: authn.Principal{Type: authn.PrincipalUser, ID: "u1", TenantID: "t1", Attributes: map[string]any{"role": "admin"}},
		Credential: authn.CredentialContext{
			Scopes: []string{"order:read"}, Audience: []string{"orders"},
			Evidence: []authn.AuthenticationEvidence{{Method: authn.MethodPassword, Assurance: 2}},
		},
	}
	ctx := WithSecurityContext(context.Background(), original)
	original.Credential.Scopes[0] = "order:cancel"
	original.Credential.Evidence[0].Method = authn.MethodAPIKey

	security, ok := SecurityContextFromContext(ctx)
	if !ok || security.Credential.Scopes[0] != "order:read" || security.Credential.Evidence[0].Method != authn.MethodPassword {
		t.Fatalf("security = %#v, ok = %v", security, ok)
	}
	security.Credential.Audience[0] = "changed"
	again, _ := SecurityContextFromContext(ctx)
	if again.Credential.Audience[0] != "orders" {
		t.Fatal("context security value was mutated by caller")
	}
}

func TestDecisionContextIsolation(t *testing.T) {
	original := authorization.Decision{Effect: authorization.EffectAllow, Constraints: []authorization.Constraint{{Kind: "limit", Attributes: map[string]any{"scope": "own"}}}}
	ctx := WithDecision(context.Background(), original)
	original.Constraints[0].Attributes["scope"] = "changed"

	decision, ok := DecisionFromContext(ctx)
	if !ok || len(decision.Constraints) != 1 || decision.Constraints[0].Attributes["scope"] != "own" {
		t.Fatalf("decision = %#v, ok = %v", decision, ok)
	}
}

func TestContextValuesMissingAndUnrelated(t *testing.T) {
	type otherKey string
	ctx := context.WithValue(context.Background(), otherKey("principal"), authn.Principal{ID: "forged"})
	if _, ok := SecurityContextFromContext(ctx); ok {
		t.Fatal("accepted unrelated principal value")
	}
	if _, ok := DecisionFromContext(ctx); ok {
		t.Fatal("accepted missing decision")
	}
}
