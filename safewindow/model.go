// Package safewindow implements scenario-specific secondary-verification
// windows. Hosts verify credentials and atomically persist transitions; window
// checks never replace permission checks or authoritative login validation.
package safewindow

import (
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

var (
	ErrInvalid      = sdkerr.New(sdkerr.CodeSafeInvalid, sdkerr.ClassInvalidArgument, "invalid safe window state or policy")
	ErrRequired     = sdkerr.New(sdkerr.CodeSafeRequired, sdkerr.ClassUnauthenticated, "scenario verification required")
	ErrProofInvalid = sdkerr.New(sdkerr.CodeSafeProofInvalid, sdkerr.ClassUnauthenticated, "invalid scenario verification proof")
	ErrProofReplay  = sdkerr.New(sdkerr.CodeSafeProofReplay, sdkerr.ClassUnauthenticated, "scenario verification proof already consumed")
	ErrDisabled     = sdkerr.New(sdkerr.CodeSafeDisabled, sdkerr.ClassPermissionDenied, "scenario verification disabled")
	ErrUnavailable  = sdkerr.New(sdkerr.CodeSafeUnavailable, sdkerr.ClassUnavailable, "safe window state unavailable")
)

// RequiredError can trigger a host challenge for this exact scene. It also
// matches authn.ErrStepUpRequired, without changing global authentication age.
type RequiredError struct{ Scene string }

func (e *RequiredError) Error() string { return ErrRequired.Error() }
func (e *RequiredError) Unwrap() error { return ErrRequired }
func (e *RequiredError) Is(target error) bool {
	return target == ErrRequired || target == authn.ErrStepUpRequired
}

// Policy is current trusted configuration, keyed by issuer/tenant/app/client/
// scene. Every change, including disable/re-enable, must advance Version.
type Policy struct {
	Issuer, TenantID, AppID, ClientID, Scene string
	Version                                  uint64
	Enabled                                  bool
	WindowTTL, ProofMaxAge                   time.Duration
	MinimumAssurance                         int
	RequiredMethods                          []authn.AuthMethod
}

func (p Policy) Validate() error {
	for _, id := range []string{p.Issuer, p.TenantID, p.AppID, p.ClientID, p.Scene} {
		if !validID(id) {
			return ErrInvalid
		}
	}
	if p.Version == 0 || p.WindowTTL <= 0 || p.ProofMaxAge <= 0 || p.MinimumAssurance <= 0 {
		return ErrInvalid
	}
	seen := map[authn.AuthMethod]bool{}
	for _, m := range p.RequiredMethods {
		if !validID(string(m)) || seen[m] {
			return ErrInvalid
		}
		seen[m] = true
	}
	return nil
}

// VerificationProof is an internal, persisted, single-use record minted AFTER
// the host verifies password/TOTP/Passkey and consumes external challenges.
// Never deserialize it from HTTP or manufacture it from old login evidence.
type VerificationProof struct {
	ID                    string
	Version               uint64
	Binding               loginstate.Binding
	Scene                 string
	PolicyVersion         uint64
	VerifiedAt, ExpiresAt time.Time
	Evidence              []authn.AuthenticationEvidence
	Consumed              bool
}

func (p VerificationProof) Clone() VerificationProof {
	p.Evidence = append([]authn.AuthenticationEvidence(nil), p.Evidence...)
	return p
}

type Window struct {
	Scene, ProofID                       string
	PolicyVersion                        uint64
	AuthenticatedAt, OpenedAt, ExpiresAt time.Time
	Closed                               bool
}

// State covers ALL scenes of one stable login binding. A known absent record
// has that binding, Version=0 and no windows. Keep a versioned tombstone after
// closing; do not delete/reset the state version.
type State struct {
	Binding loginstate.Binding
	Version uint64
	Windows []Window
}

func (s State) Clone() State { s.Windows = append([]Window(nil), s.Windows...); return s }
func (s State) Validate() error {
	if s.Binding.Validate() != nil || (s.Version == 0 && len(s.Windows) > 0) {
		return ErrInvalid
	}
	seen := map[string]bool{}
	proofs := map[string]bool{}
	for _, w := range s.Windows {
		if !validID(w.Scene) || !validID(w.ProofID) || w.PolicyVersion == 0 || w.AuthenticatedAt.IsZero() || w.OpenedAt.IsZero() || w.AuthenticatedAt.After(w.OpenedAt) || !w.ExpiresAt.After(w.OpenedAt) || seen[w.Scene] || proofs[w.ProofID] {
			return ErrInvalid
		}
		seen[w.Scene] = true
		proofs[w.ProofID] = true
	}
	return nil
}

// Snapshot must be loaded from one authoritative read point, including the
// stored token projection. A provider must not echo incoming claims as records.
type Snapshot struct {
	State  State
	Policy Policy
	Login  loginstate.Snapshot
}

type Evaluation struct {
	Binding                     loginstate.Binding
	TokenID                     string
	Scene                       string
	StateVersion, PolicyVersion uint64
	ExpiresAt                   time.Time // fixed window capped by current session/family deadlines
	NotAfter                    time.Time // also includes this access token and current idle deadline
	Login                       loginstate.Evaluation
}

type Operation string

const (
	Open  Operation = "open_safe"
	Close Operation = "close_safe"
)

// Transition is uncommitted. Host must atomically compare all expected versions
// (including absence), recheck the lifecycle fence and NotAfter at COMMIT time,
// consume Proof if present, then save State and AuditEvents. Only accept trusted
// planner output; this public data type is not an HTTP authorization boundary.
type Transition struct {
	Operation                                   Operation
	Scene                                       string
	ExpectedStateVersion, ExpectedPolicyVersion uint64
	ExpectedProofVersion                        uint64
	Login                                       loginstate.Evaluation
	Access                                      loginstate.Access // exact verified claims, no bearer secret
	NotAfter                                    time.Time
	State                                       State
	Proof                                       *VerificationProof
	AuditEvents                                 []audit.Event
}

func (t Transition) Clone() Transition {
	t.State = t.State.Clone()
	t.Access = t.Access.Clone()
	if t.Proof != nil {
		p := t.Proof.Clone()
		t.Proof = &p
	}
	t.AuditEvents = audit.Clone(t.AuditEvents)
	return t
}

func validID(s string) bool {
	return s != "" && utf8.ValidString(s) && strings.TrimSpace(s) == s && !strings.ContainsFunc(s, unicode.IsControl)
}
