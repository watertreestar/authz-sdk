package authz

import (
	authorization "authz-sdk/authz"
	"testing"
)

func TestDecisionRequiresExplicitEffect(t *testing.T) {
	for _, effect := range []authorization.Effect{"", authorization.EffectDeny} {
		if (authorization.Decision{Effect: effect}).Allowed() {
			t.Fatalf("effect %q allowed", effect)
		}
	}
	if !(authorization.Decision{Effect: authorization.EffectModify}).Allowed() {
		t.Fatal("modify must be allowed with enforcement")
	}
}
