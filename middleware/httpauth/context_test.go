package httpauth

import (
	"context"
	"testing"

	authz "authz-sdk"
	"authz-sdk/authn"
)

func TestPrincipalContextIsolation(t *testing.T) {
	original := authn.Principal{Type: authn.PrincipalUser, ID: "u1", Attributes: map[string]any{"role": "admin"}, Methods: []authn.AuthMethod{authn.MethodSession}}
	ctx := WithPrincipal(context.Background(), original)
	original.Attributes["role"] = "changed"
	original.Methods[0] = authn.MethodBearer

	principal, ok := PrincipalFromContext(ctx)
	if !ok || principal.Attributes["role"] != "admin" || principal.Methods[0] != authn.MethodSession {
		t.Fatalf("principal = %#v, ok = %v", principal, ok)
	}
	principal.Attributes["role"] = "again"
	second, _ := PrincipalFromContext(ctx)
	if second.Attributes["role"] != "admin" {
		t.Fatal("context principal was mutated by caller")
	}
}

func TestDecisionContextIsolation(t *testing.T) {
	original := authz.Decision{Allowed: true, Constraints: []authz.Constraint{{Kind: "limit", Attributes: map[string]any{"scope": "own"}}}}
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
	if _, ok := PrincipalFromContext(ctx); ok {
		t.Fatal("accepted unrelated principal value")
	}
	if _, ok := DecisionFromContext(ctx); ok {
		t.Fatal("accepted missing decision")
	}
}
