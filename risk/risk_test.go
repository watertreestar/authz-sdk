package risk

import (
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
)

func TestRiskAllowStepUpAndDeny(t *testing.T) {
	p := DefaultPolicy()
	allow, err := Evaluate(Signals{TenantID: "t", AccountID: "a", Device: Device{ID: "d", Known: true, Trusted: true}}, p)
	if err != nil || allow.Effect != EffectAllow {
		t.Fatalf("%+v %v", allow, err)
	}
	step, err := Evaluate(Signals{TenantID: "t", AccountID: "a", Device: Device{ID: "new"}}, p)
	if err != nil || step.Effect != EffectStepUp || len(step.RequiredMethods) != 2 || step.RequiredMethods[0] != authn.MethodTOTP {
		t.Fatalf("%+v %v", step, err)
	}
	deny, err := Evaluate(Signals{TenantID: "t", AccountID: "a", Device: Device{ID: "d", Known: true, Trusted: true}, CredentialLeaked: true}, p)
	if err != nil || deny.Effect != EffectDeny {
		t.Fatalf("%+v %v", deny, err)
	}
	event := deny.AuditEvent(Signals{TenantID: "t", AccountID: "a", Device: Device{ID: "d"}}, "system", time.Unix(1, 0))
	if event.Outcome != audit.OutcomeDenied || event.Code == "" || !event.Valid() {
		t.Fatalf("event=%+v", event)
	}
}

func TestRiskMediumNetworkChangeAndInvalidPolicy(t *testing.T) {
	p := DefaultPolicy()
	decision, err := Evaluate(Signals{TenantID: "t", AccountID: "a", Device: Device{ID: "d", Known: true, Trusted: true}, Network: "new", PreviousNetwork: "old"}, p)
	if err != nil || decision.Level != LevelMedium || decision.Effect != EffectAllow {
		t.Fatalf("decision=%+v err=%v", decision, err)
	}
	p.FailedAttemptThreshold = 0
	if _, err = Evaluate(Signals{TenantID: "t", AccountID: "a"}, p); err == nil {
		t.Fatal("expected invalid policy")
	}
}
