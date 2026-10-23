package authz

import (
	"testing"

	"authz-sdk/authn"
)

func TestDecisionCompatibilityAndPrincipalConversion(t *testing.T) {
	if !(Decision{Allowed: true}).IsAllowed() {
		t.Fatal("legacy allowed decision should be allowed")
	}
	if !(Decision{Effect: EffectModify}).IsAllowed() {
		t.Fatal("modify decision should be allowed")
	}
	if (Decision{Effect: EffectDeny, Allowed: true}).IsAllowed() {
		t.Fatal("explicit deny should override legacy allowed flag")
	}
	principal := authn.Principal{Type: authn.PrincipalUser, ID: "u1", TenantID: "t1", Attributes: map[string]any{"department": "finance"}}
	subject, err := PrincipalToSubject(principal)
	if err != nil || subject.ID != "u1" || subject.Attributes["department"] != "finance" {
		t.Fatalf("PrincipalToSubject() = %#v, %v", subject, err)
	}
	principal.Attributes["count"] = 1
	if _, err := PrincipalToSubject(principal); err == nil {
		t.Fatal("non-string attribute should fail conversion")
	}
}
