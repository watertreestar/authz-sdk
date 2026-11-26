package risk

import (
	"context"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

type AttemptPhase string

const (
	AttemptBegin   AttemptPhase = "begin"
	AttemptSuccess AttemptPhase = "success"
	AttemptFailure AttemptPhase = "failure"
)

var (
	ErrInvalidAttempt          = sdkerr.New(sdkerr.CodeAttemptInvalid, sdkerr.ClassInvalidArgument, "invalid authentication attempt")
	ErrAttemptGuardUnavailable = sdkerr.New(sdkerr.CodeAttemptGuardUnavailable, sdkerr.ClassUnavailable, "attempt guard unavailable")
)

// Attempt contains non-secret dimensions supplied to a host-owned atomic
// counter/risk implementation. AttemptID correlates begin and completion.
type Attempt struct {
	AttemptID string
	Phase     AttemptPhase
	TenantID  string
	AccountID string
	ClientID  string
	DeviceID  string
	ClientIP  string
	Action    string
	At        time.Time
}

func (a Attempt) Validate() error {
	if !attemptID(a.AttemptID) || !attemptID(a.TenantID) || strings.TrimSpace(a.Action) == "" || a.At.IsZero() || (a.Phase != AttemptBegin && a.Phase != AttemptSuccess && a.Phase != AttemptFailure) {
		return ErrInvalidAttempt
	}
	return nil
}

type AttemptResult struct {
	Effect          Effect
	RetryAfter      time.Duration
	FailureCount    int
	Score           int
	Level           Level
	Reasons         []string
	RequiredMethods []authn.AuthMethod
}

func (r AttemptResult) Validate() error {
	if r.FailureCount < 0 || r.Score < 0 || r.RetryAfter < 0 || (r.Effect != EffectAllow && r.Effect != EffectStepUp && r.Effect != EffectDeny) {
		return ErrInvalidAttempt
	}
	if r.Effect == EffectStepUp && len(r.RequiredMethods) == 0 {
		return ErrInvalidAttempt
	}
	if r.Level != "" && r.Level != LevelLow && r.Level != LevelMedium && r.Level != LevelHigh && r.Level != LevelCritical {
		return ErrInvalidAttempt
	}
	seen := map[authn.AuthMethod]struct{}{}
	for _, method := range r.RequiredMethods {
		if !validAttemptMethod(method) {
			return ErrInvalidAttempt
		}
		if _, duplicate := seen[method]; duplicate {
			return ErrInvalidAttempt
		}
		seen[method] = struct{}{}
	}
	for _, reason := range r.Reasons {
		if reason == "" || reason != strings.TrimSpace(reason) || strings.ContainsAny(reason, "\x00\r\n") {
			return ErrInvalidAttempt
		}
	}
	return nil
}

func (r AttemptResult) Decision() (Decision, error) {
	if err := r.Validate(); err != nil {
		return Decision{}, err
	}
	return Decision{Effect: r.Effect, Level: r.Level, Score: r.Score, Reasons: append([]string(nil), r.Reasons...), RequiredMethods: append([]authn.AuthMethod(nil), r.RequiredMethods...)}, nil
}

// AttemptGuard is implemented by the host. Each call must atomically apply the
// phase to shared counters and return the resulting admission decision.
type AttemptGuard interface {
	GuardAttempt(context.Context, Attempt) (AttemptResult, error)
}

type AttemptGuardFunc func(context.Context, Attempt) (AttemptResult, error)

func (f AttemptGuardFunc) GuardAttempt(ctx context.Context, attempt Attempt) (AttemptResult, error) {
	return f(ctx, attempt)
}

// Guard validates both sides of the host boundary and fails closed on errors.
func Guard(ctx context.Context, guard AttemptGuard, attempt Attempt) (AttemptResult, error) {
	if guard == nil || attempt.Validate() != nil {
		return AttemptResult{}, ErrInvalidAttempt
	}
	result, err := guard.GuardAttempt(ctx, attempt)
	if err != nil {
		return AttemptResult{}, ErrAttemptGuardUnavailable
	}
	if err := result.Validate(); err != nil {
		return AttemptResult{}, err
	}
	return result, nil
}

func attemptID(value string) bool {
	trimmed := strings.TrimSpace(value)
	return value == trimmed && value != "" && len(value) <= 256 && !strings.ContainsAny(value, "\x00\r\n")
}

func validAttemptMethod(method authn.AuthMethod) bool {
	switch method {
	case authn.MethodSession, authn.MethodBearer, authn.MethodPassword, authn.MethodAPIKey, authn.MethodMTLS, authn.MethodHMAC, authn.MethodOIDC, authn.MethodTOTP, authn.MethodWebAuthn, authn.MethodSMS:
		return true
	default:
		return false
	}
}
