package authn

import (
	"authz-sdk/sdkerr"
	"fmt"
	"slices"
	"time"
)

var (
	ErrStepUpRequired           = sdkerr.New(sdkerr.CodeAuthStepUpRequired, sdkerr.ClassUnauthenticated, "step-up authentication required")
	ErrInvalidStepUpRequirement = sdkerr.New(sdkerr.CodeAuthInvalidPolicy, sdkerr.ClassInvalidArgument, "invalid step-up requirement")
)

// StepUpRequirement describes authentication properties required by a
// sensitive operation.
type StepUpRequirement struct {
	MinimumAssurance int
	MaximumAge       time.Duration
	RequiredMethods  []AuthMethod
}

// StepUpChallenge explains why an otherwise authenticated request needs a
// stronger or more recent proof. It contains no credential material.
type StepUpChallenge struct {
	Requirement       StepUpRequirement
	CurrentAssurance  int
	MissingMethods    []AuthMethod
	AuthenticationOld bool
}

func (c *StepUpChallenge) Error() string {
	if c == nil {
		return ErrStepUpRequired.Error()
	}
	return fmt.Sprintf("%s: assurance=%d missing_methods=%v authentication_old=%t",
		ErrStepUpRequired, c.CurrentAssurance, c.MissingMethods, c.AuthenticationOld)
}

func (c *StepUpChallenge) Unwrap() error { return ErrStepUpRequired }

// Is keeps the former insufficient-assurance contract compatible while also
// allowing callers to identify the broader Step-up condition.
func (c *StepUpChallenge) Is(target error) bool {
	if target == ErrStepUpRequired {
		return true
	}
	return target == ErrInsufficientAssurance && c.CurrentAssurance < c.Requirement.MinimumAssurance
}

// EvaluateStepUp deterministically checks assurance, methods and freshness.
// It never initiates a login/MFA flow and never stores challenge state.
func EvaluateStepUp(context SecurityContext, requirement StepUpRequirement, now time.Time) error {
	if requirement.MinimumAssurance < 0 || requirement.MaximumAge < 0 {
		return ErrInvalidStepUpRequirement
	}
	requiredMethods := uniqueMethods(requirement.RequiredMethods)
	if requirement.MinimumAssurance == 0 && requirement.MaximumAge == 0 && len(requiredMethods) == 0 {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}

	evidence := append([]AuthenticationEvidence(nil), context.Credential.Evidence...)
	if len(evidence) == 0 {
		for _, method := range context.Principal.Methods {
			evidence = append(evidence, AuthenticationEvidence{Method: method, Assurance: context.Principal.Assurance})
		}
	}

	currentAssurance := 0
	methods := make([]AuthMethod, 0, len(evidence))
	recentAssurance := 0
	hasRecentEvidence := requirement.MaximumAge == 0
	for _, proof := range evidence {
		if proof.Assurance > currentAssurance {
			currentAssurance = proof.Assurance
		}
		recent := requirement.MaximumAge == 0
		if requirement.MaximumAge > 0 && !proof.AuthenticatedAt.IsZero() && !proof.AuthenticatedAt.After(now) && now.Sub(proof.AuthenticatedAt) <= requirement.MaximumAge {
			recent = true
			hasRecentEvidence = true
		}
		// When freshness is required, a method only satisfies Step-up when
		// that method itself was proved inside the freshness window.
		if recent && proof.Method != "" && !slices.Contains(methods, proof.Method) {
			methods = append(methods, proof.Method)
		}
		if recent && proof.Assurance > recentAssurance {
			recentAssurance = proof.Assurance
		}
	}
	if context.Principal.Assurance > currentAssurance {
		currentAssurance = context.Principal.Assurance
	}

	missing := make([]AuthMethod, 0)
	for _, required := range requiredMethods {
		if !slices.Contains(methods, required) {
			missing = append(missing, required)
		}
	}
	old := requirement.MaximumAge > 0 && !hasRecentEvidence
	assurance := currentAssurance
	if requirement.MaximumAge > 0 {
		assurance = recentAssurance
	}
	if assurance >= requirement.MinimumAssurance && len(missing) == 0 && !old {
		return nil
	}
	return &StepUpChallenge{
		Requirement:       StepUpRequirement{MinimumAssurance: requirement.MinimumAssurance, MaximumAge: requirement.MaximumAge, RequiredMethods: append([]AuthMethod(nil), requiredMethods...)},
		CurrentAssurance:  currentAssurance,
		MissingMethods:    missing,
		AuthenticationOld: old || (requirement.MaximumAge > 0 && assurance < requirement.MinimumAssurance),
	}
}

func uniqueMethods(values []AuthMethod) []AuthMethod {
	result := make([]AuthMethod, 0, len(values))
	for _, value := range values {
		if value != "" && !slices.Contains(result, value) {
			result = append(result, value)
		}
	}
	return result
}
