package risk

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/authn"
)

func TestAttemptGuardDecision(t *testing.T) {
	attempt := Attempt{AttemptID: "a", Phase: AttemptBegin, TenantID: "t", AccountID: "u", Action: "login", At: time.Now()}
	guard := AttemptGuardFunc(func(context.Context, Attempt) (AttemptResult, error) {
		return AttemptResult{Effect: EffectStepUp, Level: LevelHigh, Score: 70, FailureCount: 4, RequiredMethods: []authn.AuthMethod{authn.MethodWebAuthn}}, nil
	})
	result, err := Guard(context.Background(), guard, attempt)
	if err != nil {
		t.Fatal(err)
	}
	decision, err := result.Decision()
	if err != nil || decision.Effect != EffectStepUp || len(decision.RequiredMethods) != 1 {
		t.Fatalf("decision=%#v err=%v", decision, err)
	}
}

func TestAttemptGuardFailsClosed(t *testing.T) {
	attempt := Attempt{AttemptID: "a", Phase: AttemptBegin, TenantID: "t", Action: "login", At: time.Now()}
	if _, err := Guard(context.Background(), AttemptGuardFunc(func(context.Context, Attempt) (AttemptResult, error) { return AttemptResult{}, errors.New("down") }), attempt); !errors.Is(err, ErrAttemptGuardUnavailable) {
		t.Fatalf("err=%v", err)
	}
	bad := AttemptGuardFunc(func(context.Context, Attempt) (AttemptResult, error) { return AttemptResult{Effect: EffectStepUp}, nil })
	if _, err := Guard(context.Background(), bad, attempt); !errors.Is(err, ErrInvalidAttempt) {
		t.Fatalf("err=%v", err)
	}
}
