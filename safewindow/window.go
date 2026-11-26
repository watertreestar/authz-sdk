package safewindow

import (
	"math"
	"sort"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
)

// OpenSafe computes a candidate window after real scenario verification. The
// fixed deadline starts at the oldest submitted verification evidence, not at
// this call's time. A delayed/replayed request therefore cannot renew a window.
// The caller must commit the transition before reporting verification success.
func OpenSafe(s Snapshot, a loginstate.Access, proof VerificationProof, now time.Time) (Transition, error) {
	e, err := validateSnapshot(s, a, now)
	if err != nil {
		return Transition{}, err
	}
	p := s.Policy
	if !p.Enabled {
		return Transition{}, ErrDisabled
	}
	if s.State.Version == math.MaxUint64 {
		return Transition{}, ErrInvalid
	}
	if proof.Binding != a.Binding || proof.Scene != p.Scene || proof.PolicyVersion != p.Version || !validID(proof.ID) || proof.Version == 0 || proof.Version == math.MaxUint64 || proof.VerifiedAt.IsZero() || proof.VerifiedAt.Before(s.Login.Session.CreatedAt) || proof.VerifiedAt.After(now) || !proof.ExpiresAt.After(proof.VerifiedAt) || !now.Before(proof.ExpiresAt) || len(proof.Evidence) == 0 {
		return Transition{}, ErrProofInvalid
	}
	if proof.Consumed {
		return Transition{}, ErrProofReplay
	}
	// A saved window also catches an accidentally reissued local proof ID. The
	// host must still guard the durable consumed proof against all concurrent opens.
	for _, w := range s.State.Windows {
		if w.ProofID == proof.ID {
			return Transition{}, ErrProofReplay
		}
	}
	anchor := proof.VerifiedAt
	for _, evidence := range proof.Evidence {
		if !validID(string(evidence.Method)) || !validID(evidence.VerificationID) || evidence.Assurance <= 0 || evidence.AuthenticatedAt.IsZero() || evidence.AuthenticatedAt.Before(s.Login.Session.CreatedAt) || evidence.AuthenticatedAt.After(proof.VerifiedAt) || !now.Before(evidence.AuthenticatedAt.Add(p.ProofMaxAge)) {
			return Transition{}, ErrProofInvalid
		}
		anchor = earliest(anchor, evidence.AuthenticatedAt)
	}
	security := authn.SecurityContext{Credential: authn.CredentialContext{Evidence: append([]authn.AuthenticationEvidence(nil), proof.Evidence...)}}
	if err := authn.EvaluateStepUp(security, authn.StepUpRequirement{MinimumAssurance: p.MinimumAssurance, MaximumAge: p.ProofMaxAge, RequiredMethods: p.RequiredMethods}, now); err != nil {
		return Transition{}, err
	}
	end := earliest(anchor.Add(p.WindowTTL), e.SessionDeadline, e.FamilyDeadline)
	if !now.Before(end) {
		return Transition{}, ErrProofInvalid
	}
	w := Window{Scene: p.Scene, ProofID: proof.ID, PolicyVersion: p.Version, AuthenticatedAt: anchor, OpenedAt: now, ExpiresAt: end}
	next := s.State.Clone()
	found := false
	for i, old := range next.Windows {
		if old.Scene == p.Scene {
			next.Windows[i] = w
			found = true
			break
		}
	}
	if !found {
		next.Windows = append(next.Windows, w)
	}
	sort.Slice(next.Windows, func(i, j int) bool { return next.Windows[i].Scene < next.Windows[j].Scene })
	next.Version++
	consumed := proof.Clone()
	consumed.Consumed = true
	consumed.Version++
	event := windowEvent(next, p.Scene, "safe.opened", now)
	event.AuthenticationMethods = make([]string, len(proof.Evidence))
	for i, evidence := range proof.Evidence {
		event.AuthenticationMethods[i] = string(evidence.Method)
		event.Assurance = max(event.Assurance, evidence.Assurance)
	}
	event.Details["expires_at"] = end.UTC().Format(time.RFC3339Nano)
	return Transition{Operation: Open, Scene: p.Scene, ExpectedStateVersion: s.State.Version, ExpectedPolicyVersion: p.Version, ExpectedProofVersion: proof.Version, Login: e, Access: a.Clone(), NotAfter: earliest(end, proof.ExpiresAt, anchor.Add(p.ProofMaxAge), a.ExpiresAt, e.IdleDeadline), State: next, Proof: &consumed, AuditEvents: []audit.Event{event}}, nil
}

// CheckSafe is read-only: it never touches a session, extends a window, changes
// token evidence, or grants a business permission. Logout, account barriers,
// client disablement, idle expiry and token revocation are rechecked online.
func CheckSafe(s Snapshot, a loginstate.Access, now time.Time) (Evaluation, error) {
	e, err := validateSnapshot(s, a, now)
	if err != nil {
		return Evaluation{}, err
	}
	if !s.Policy.Enabled {
		return Evaluation{}, ErrDisabled
	}
	for _, w := range s.State.Windows {
		if w.Scene != s.Policy.Scene {
			continue
		}
		end := earliest(w.ExpiresAt, e.SessionDeadline, e.FamilyDeadline)
		if w.Closed || w.PolicyVersion != s.Policy.Version || !now.Before(end) {
			break
		}
		return Evaluation{Binding: a.Binding, TokenID: a.TokenID, Scene: w.Scene, StateVersion: s.State.Version, PolicyVersion: s.Policy.Version, ExpiresAt: end, NotAfter: earliest(end, a.ExpiresAt, e.IdleDeadline), Login: e}, nil
	}
	return Evaluation{}, &RequiredError{Scene: s.Policy.Scene}
}

// CloseSafe closes one scene without changing any other window. It can close a
// window after that scene's policy is disabled. A missing/closed window is a
// no-op; no repeated audit event or new state version is generated.
func CloseSafe(s Snapshot, a loginstate.Access, now time.Time) (Transition, error) {
	e, err := validateSnapshot(s, a, now)
	if err != nil {
		return Transition{}, err
	}
	t := Transition{Operation: Close, Scene: s.Policy.Scene, ExpectedStateVersion: s.State.Version, ExpectedPolicyVersion: s.Policy.Version, Login: e, Access: a.Clone(), NotAfter: earliest(e.SessionDeadline, e.FamilyDeadline, e.IdleDeadline, a.ExpiresAt), State: s.State.Clone()}
	for i, w := range t.State.Windows {
		if w.Scene != s.Policy.Scene || w.Closed {
			continue
		}
		if s.State.Version == math.MaxUint64 {
			return Transition{}, ErrInvalid
		}
		t.State.Windows[i].Closed = true
		t.State.Version++
		t.AuditEvents = []audit.Event{windowEvent(t.State, s.Policy.Scene, "safe.closed", now)}
		break
	}
	return t, nil
}

func validateSnapshot(s Snapshot, a loginstate.Access, now time.Time) (loginstate.Evaluation, error) {
	if now.IsZero() || s.State.Validate() != nil || s.Policy.Validate() != nil {
		return loginstate.Evaluation{}, ErrInvalid
	}
	b, p := a.Binding, s.Policy
	if s.State.Binding != b || p.Issuer != b.Issuer || p.TenantID != b.TenantID || p.AppID != b.AppID || p.ClientID != b.ClientID {
		return loginstate.Evaluation{}, loginstate.ErrBindingInvalid
	}
	for _, w := range s.State.Windows {
		if w.OpenedAt.After(now) || w.AuthenticatedAt.Before(s.Login.Session.CreatedAt) {
			return loginstate.Evaluation{}, ErrInvalid
		}
		if w.Scene == p.Scene && w.PolicyVersion == p.Version && w.ExpiresAt.After(w.AuthenticatedAt.Add(p.WindowTTL)) {
			return loginstate.Evaluation{}, ErrInvalid
		}
	}
	return loginstate.EvaluateLifecycle(a, s.Login, now)
}
func earliest(first time.Time, rest ...time.Time) time.Time {
	for _, t := range rest {
		if !t.IsZero() && t.Before(first) {
			first = t
		}
	}
	return first
}
func windowEvent(s State, scene, action string, now time.Time) audit.Event {
	b := s.Binding
	identity := audit.Identity{Type: "user", ID: b.SubjectID, TenantID: b.TenantID}
	return audit.Event{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryAuthentication, Action: action, Outcome: audit.OutcomeSuccess, TenantID: b.TenantID, AppID: b.AppID, Actor: identity, Subject: identity, SessionID: b.SessionID, StateVersion: s.Version, At: now, Details: map[string]string{"scene": scene}}
}
