package authn

import (
	"errors"
	"slices"
	"testing"
	"time"
)

func TestEvaluateStepUp(t *testing.T) {
	now := time.Date(2026, 10, 24, 10, 0, 0, 0, time.UTC)
	tests := []struct {
		name        string
		context     SecurityContext
		requirement StepUpRequirement
		wantError   bool
		wantOld     bool
		wantMissing []AuthMethod
	}{
		{
			name: "认证强度不足",
			context: SecurityContext{Credential: CredentialContext{Evidence: []AuthenticationEvidence{
				{Method: MethodPassword, Assurance: 1, AuthenticatedAt: now},
			}}},
			requirement: StepUpRequirement{MinimumAssurance: 2},
			wantError:   true,
		},
		{
			name: "认证已经过期",
			context: SecurityContext{Credential: CredentialContext{Evidence: []AuthenticationEvidence{
				{Method: MethodPassword, Assurance: 2, AuthenticatedAt: now.Add(-31 * time.Minute)},
			}}},
			requirement: StepUpRequirement{MinimumAssurance: 2, MaximumAge: 30 * time.Minute},
			wantError:   true,
			wantOld:     true,
		},
		{
			name: "缺少必需方式",
			context: SecurityContext{Credential: CredentialContext{Evidence: []AuthenticationEvidence{
				{Method: MethodPassword, Assurance: 2, AuthenticatedAt: now},
			}}},
			requirement: StepUpRequirement{RequiredMethods: []AuthMethod{MethodPassword, MethodTOTP}},
			wantError:   true,
			wantMissing: []AuthMethod{MethodTOTP},
		},
		{
			name: "未来认证时间失败关闭",
			context: SecurityContext{Credential: CredentialContext{Evidence: []AuthenticationEvidence{
				{Method: MethodWebAuthn, Assurance: 3, AuthenticatedAt: now.Add(time.Second)},
			}}},
			requirement: StepUpRequirement{MinimumAssurance: 3, MaximumAge: time.Minute, RequiredMethods: []AuthMethod{MethodWebAuthn}},
			wantError:   true,
			wantOld:     true,
			wantMissing: []AuthMethod{MethodWebAuthn},
		},
		{
			name: "旧方式不能满足时效要求",
			context: SecurityContext{Credential: CredentialContext{Evidence: []AuthenticationEvidence{
				{Method: MethodPassword, Assurance: 2, AuthenticatedAt: now.Add(-time.Hour)},
				{Method: MethodTOTP, Assurance: 2, AuthenticatedAt: now.Add(-time.Minute)},
			}}},
			requirement: StepUpRequirement{MinimumAssurance: 2, MaximumAge: 5 * time.Minute, RequiredMethods: []AuthMethod{MethodPassword, MethodTOTP}},
			wantError:   true,
			wantMissing: []AuthMethod{MethodPassword},
		},
		{
			name: "满足全部条件",
			context: SecurityContext{Credential: CredentialContext{Evidence: []AuthenticationEvidence{
				{Method: MethodPassword, Assurance: 2, AuthenticatedAt: now.Add(-2 * time.Minute)},
				{Method: MethodTOTP, Assurance: 3, AuthenticatedAt: now.Add(-time.Minute)},
			}}},
			requirement: StepUpRequirement{MinimumAssurance: 3, MaximumAge: 5 * time.Minute, RequiredMethods: []AuthMethod{MethodPassword, MethodTOTP}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := EvaluateStepUp(test.context, test.requirement, now)
			if !test.wantError {
				if err != nil {
					t.Fatalf("EvaluateStepUp() error = %v", err)
				}
				return
			}
			if !errors.Is(err, ErrStepUpRequired) {
				t.Fatalf("error = %v, want ErrStepUpRequired", err)
			}
			var challenge *StepUpChallenge
			if !errors.As(err, &challenge) {
				t.Fatalf("error = %T, want *StepUpChallenge", err)
			}
			if challenge.AuthenticationOld != test.wantOld || !slices.Equal(challenge.MissingMethods, test.wantMissing) {
				t.Fatalf("challenge = %#v", challenge)
			}
		})
	}
}

func TestEvaluateStepUpRejectsInvalidRequirement(t *testing.T) {
	err := EvaluateStepUp(SecurityContext{}, StepUpRequirement{MaximumAge: -time.Second}, time.Now())
	if !errors.Is(err, ErrInvalidStepUpRequirement) {
		t.Fatalf("error = %v", err)
	}
}

func TestStepUpChallengeErrorCompatibility(t *testing.T) {
	var nilChallenge *StepUpChallenge
	if nilChallenge.Error() != ErrStepUpRequired.Error() {
		t.Fatalf("nil challenge error = %q", nilChallenge.Error())
	}
	challenge := &StepUpChallenge{Requirement: StepUpRequirement{MinimumAssurance: 2}, CurrentAssurance: 1}
	if challenge.Error() == "" || !errors.Is(challenge, ErrStepUpRequired) || !errors.Is(challenge, ErrInsufficientAssurance) {
		t.Fatalf("challenge compatibility failed: %v", challenge)
	}
	challenge.CurrentAssurance = 2
	if errors.Is(challenge, ErrInsufficientAssurance) {
		t.Fatal("sufficient assurance matched ErrInsufficientAssurance")
	}
}
