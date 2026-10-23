package authorization

import "testing"

func TestDecisionConstructors(t *testing.T) {
	allowed := Allow("ok", "test")
	if !allowed.Allowed() || allowed.Effect != EffectAllow || allowed.Reason != "ok" || allowed.Source != "test" {
		t.Fatalf("Allow() = %#v", allowed)
	}
	denied := Deny("no", "test")
	if denied.Allowed() || denied.Effect != EffectDeny || denied.Reason != "no" {
		t.Fatalf("Deny() = %#v", denied)
	}
	modified := Decision{Effect: EffectModify}
	if !modified.Allowed() {
		t.Fatal("modify decision should be allowed")
	}
}
