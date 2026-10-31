package oauthflow

import (
	"slices"
	"time"
)

// Interaction is a protocol/UI decision, not permission to redirect to an
// unvalidated URI. ValidateAuthorizationRequest must run before returning errors.
type Interaction struct {
	Action string
	Error  string
}
type InteractionEvidence struct {
	Authentication    SubjectAuthenticationEvidence
	ConsentApprovedAt time.Time
	AccountSelectedAt time.Time
}

func ValidateInteractionRequest(r AuthorizationRequest) error {
	seen := map[string]bool{}
	for _, p := range r.Prompt {
		if seen[p] || (p != "none" && p != "login" && p != "consent" && p != "select_account") {
			return ErrInvalid
		}
		seen[p] = true
	}
	if seen["none"] && len(r.Prompt) != 1 {
		return ErrInvalid
	}
	if r.MaxAgeSeconds != nil && (*r.MaxAgeSeconds < 0 || *r.MaxAgeSeconds > 315360000) {
		return ErrInvalid
	}
	if (r.MaxAgeSeconds != nil || seen["login"] || seen["consent"] || seen["select_account"]) && r.RequestedAt.IsZero() {
		return ErrInvalid
	}
	return nil
}

// DecideInteraction distinguishes absent max_age from explicit zero. Fresh
// login/selection/consent evidence must be bound to this request by the host.
func DecideInteraction(r AuthorizationRequest, e InteractionEvidence, now time.Time) (Interaction, error) {
	if err := ValidateInteractionRequest(r); err != nil || r.RequestedAt.After(now) {
		return Interaction{}, ErrInvalid
	}
	result := func(action, code string) Interaction {
		if slices.Contains(r.Prompt, "none") {
			return Interaction{Error: code}
		}
		return Interaction{Action: action}
	}
	a := e.Authentication
	authenticated := a.TenantID == r.TenantID && a.SubjectID != "" && !a.AuthenticatedAt.IsZero() && !a.AuthenticatedAt.After(now) && len(a.Methods) > 0 && a.Assurance > 0
	needsLogin := !authenticated
	if slices.Contains(r.Prompt, "login") && a.AuthenticatedAt.Before(r.RequestedAt) {
		needsLogin = true
	}
	if r.MaxAgeSeconds != nil {
		if *r.MaxAgeSeconds == 0 {
			needsLogin = needsLogin || a.AuthenticatedAt.Before(r.RequestedAt)
		} else {
			needsLogin = needsLogin || now.Sub(a.AuthenticatedAt) > time.Duration(*r.MaxAgeSeconds)*time.Second
		}
	}
	if needsLogin {
		return result("login", "login_required"), nil
	}
	if slices.Contains(r.Prompt, "select_account") && (e.AccountSelectedAt.Before(r.RequestedAt) || e.AccountSelectedAt.After(now)) {
		return result("select_account", "account_selection_required"), nil
	}
	if e.ConsentApprovedAt.IsZero() || e.ConsentApprovedAt.After(now) || (slices.Contains(r.Prompt, "consent") && e.ConsentApprovedAt.Before(r.RequestedAt)) {
		return result("consent", "consent_required"), nil
	}
	return Interaction{Action: "continue"}, nil
}
