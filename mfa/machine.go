package mfa

import (
	"context"
	"strings"
	"time"

	"authz-sdk/audit"
	"authz-sdk/sdkerr"
)

var (
	ErrInvalid       = sdkerr.New(sdkerr.CodeMFAInvalid, sdkerr.ClassInvalidArgument, "invalid mfa operation")
	ErrNotFound      = sdkerr.New(sdkerr.CodeMFAInvalid, sdkerr.ClassNotFound, "mfa enrollment not found")
	ErrReplay        = sdkerr.New(sdkerr.CodeMFAReplay, sdkerr.ClassUnauthenticated, "mfa replay or authenticator clone detected")
	ErrProofRequired = sdkerr.New(sdkerr.CodeMFAProofRequired, sdkerr.ClassFailedPrecondition, "verified mfa enrollment proof is required")
)

type Machine struct{ now func() time.Time }
type Option func(*Machine)

func WithClock(clock func() time.Time) Option {
	return func(m *Machine) {
		if clock != nil {
			m.now = clock
		}
	}
}
func NewMachine(options ...Option) *Machine {
	m := &Machine{now: time.Now}
	for _, o := range options {
		if o != nil {
			o(m)
		}
	}
	return m
}

func (m *Machine) Begin(state State, e Enrollment, actor string) (State, []audit.Event, error) {
	e.ID, e.TenantID, e.AccountID, e.SecretRef, e.CredentialID, e.PublicKeyRef, e.RelyingParty, e.ChallengeID = trim(e.ID), trim(e.TenantID), trim(e.AccountID), trim(e.SecretRef), trim(e.CredentialID), trim(e.PublicKeyRef), trim(e.RelyingParty), trim(e.ChallengeID)
	if e.ID == "" || e.TenantID == "" || e.AccountID == "" || index(state, e.ID) >= 0 {
		return state, nil, ErrInvalid
	}
	if e.Method == MethodTOTP {
		var err error
		e.TOTP, err = normalizeTOTP(e.TOTP)
		if err != nil || e.SecretRef == "" {
			return state, nil, ErrInvalid
		}
	}
	if e.Method == MethodWebAuthn && (e.RelyingParty == "" || e.ChallengeID == "") {
		return state, nil, ErrInvalid
	}
	if e.Method != MethodTOTP && e.Method != MethodWebAuthn {
		return state, nil, ErrInvalid
	}
	now := m.now()
	e.Status = StatusPending
	e.Version = 1
	e.CreatedAt = now
	e.UpdatedAt = now
	next := state.Clone()
	next.Version++
	next.Enrollments = append(next.Enrollments, e)
	return next, []audit.Event{m.event("mfa.enrollment_started", e, actor, next.Version)}, nil
}
func (m *Machine) Activate(state State, id, actor string) (State, []audit.Event, error) {
	i := index(state, id)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	return state, []audit.Event{m.denied("mfa.enrollment_activate", state.Enrollments[i], actor, ErrProofRequired)}, ErrProofRequired
}

func (m *Machine) ActivateTOTP(ctx context.Context, state State, id, code string, secrets SecretProvider, actor string) (State, []audit.Event, error) {
	i := index(state, id)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	e := state.Enrollments[i]
	if e.Method != MethodTOTP || e.Status != StatusPending || secrets == nil {
		return state, []audit.Event{m.denied("mfa.totp_enrollment_activate", e, actor, ErrProofRequired)}, ErrProofRequired
	}
	secret, err := secrets.TOTPSecret(ctx, e.SecretRef)
	if err != nil || len(secret) == 0 {
		return state, []audit.Event{m.denied("mfa.totp_enrollment_activate", e, actor, ErrProofRequired)}, ErrProofRequired
	}
	defer clear(secret)
	step, ok := verifyTOTP(secret, strings.TrimSpace(code), m.now(), e.TOTP, 0)
	if !ok {
		return state, []audit.Event{m.denied("mfa.totp_enrollment_activate", e, actor, ErrProofRequired)}, ErrProofRequired
	}
	next := state.Clone()
	next.Version++
	next.Enrollments[i].Status = StatusActive
	next.Enrollments[i].LastTimestep = step
	next.Enrollments[i].LastVerifiedAt = m.now()
	next.Enrollments[i].UpdatedAt = m.now()
	next.Enrollments[i].Version++
	return next, []audit.Event{m.event("mfa.totp_enrollment_activated", next.Enrollments[i], actor, next.Version)}, nil
}

func (m *Machine) ActivateWebAuthn(state State, id string, result RegistrationResult, actor string) (State, []audit.Event, error) {
	i := index(state, id)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	e := state.Enrollments[i]
	result.CredentialID, result.PublicKeyRef, result.RelyingParty, result.ChallengeID = trim(result.CredentialID), trim(result.PublicKeyRef), trim(result.RelyingParty), trim(result.ChallengeID)
	result.Attestation.Format = trim(result.Attestation.Format)
	result.Attestation.TrustAnchorID = trim(result.Attestation.TrustAnchorID)
	result.Attestation.VerificationID = trim(result.Attestation.VerificationID)
	if e.Method != MethodWebAuthn || e.Status != StatusPending || !result.UserVerified || !validAttestation(result.Attestation, m.now()) || result.CredentialID == "" || result.PublicKeyRef == "" || result.RelyingParty != e.RelyingParty || result.ChallengeID != e.ChallengeID {
		return state, []audit.Event{m.denied("mfa.webauthn_enrollment_activate", e, actor, ErrProofRequired)}, ErrProofRequired
	}
	for j, existing := range state.Enrollments {
		if j != i && existing.CredentialID == result.CredentialID && existing.Status != StatusRevoked {
			return state, []audit.Event{m.denied("mfa.webauthn_enrollment_activate", e, actor, ErrInvalid)}, ErrInvalid
		}
	}
	next := state.Clone()
	next.Version++
	next.Enrollments[i].Status = StatusActive
	next.Enrollments[i].CredentialID = result.CredentialID
	next.Enrollments[i].PublicKeyRef = result.PublicKeyRef
	next.Enrollments[i].SignCount = result.SignCount
	next.Enrollments[i].LastVerifiedAt = m.now()
	next.Enrollments[i].UpdatedAt = m.now()
	next.Enrollments[i].Version++
	return next, []audit.Event{m.event("mfa.webauthn_enrollment_activated", next.Enrollments[i], actor, next.Version)}, nil
}

func validAttestation(evidence AttestationEvidence, now time.Time) bool {
	return evidence.Verified && evidence.VerificationID != "" && !evidence.VerifiedAt.IsZero() && !evidence.VerifiedAt.After(now)
}
func (m *Machine) SetStatus(state State, id string, status Status, actor string) (State, []audit.Event, error) {
	i := index(state, id)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	from := state.Enrollments[i].Status
	if status == StatusActive && from == StatusSuspended {
		return m.transition(state, id, from, status, "mfa.enrollment_activated", actor)
	}
	if status == StatusSuspended && from == StatusActive {
		return m.transition(state, id, from, status, "mfa.enrollment_suspended", actor)
	}
	if status == StatusRevoked && from != StatusRevoked {
		return m.transition(state, id, from, status, "mfa.enrollment_revoked", actor)
	}
	return state, nil, ErrInvalid
}
func (m *Machine) VerifyTOTP(ctx context.Context, state State, id, code string, secrets SecretProvider) (State, []audit.Event, error) {
	i := index(state, id)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	e := state.Enrollments[i]
	if e.Method != MethodTOTP || e.Status != StatusActive || secrets == nil {
		return state, nil, ErrInvalid
	}
	secret, err := secrets.TOTPSecret(ctx, e.SecretRef)
	if err != nil || len(secret) == 0 {
		return state, nil, ErrInvalid
	}
	defer clear(secret)
	step, ok := verifyTOTP(secret, strings.TrimSpace(code), m.now(), e.TOTP, e.LastTimestep)
	if !ok {
		return state, nil, ErrReplay
	}
	next := state.Clone()
	next.Version++
	next.Enrollments[i].LastTimestep = step
	next.Enrollments[i].LastVerifiedAt = m.now()
	next.Enrollments[i].UpdatedAt = m.now()
	next.Enrollments[i].Version++
	return next, []audit.Event{m.event("mfa.totp_verified", next.Enrollments[i], "", next.Version)}, nil
}
func (m *Machine) ApplyWebAuthnResult(state State, id string, result WebAuthnResult, actor string) (State, []audit.Event, error) {
	i := index(state, id)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	e := state.Enrollments[i]
	if e.Method != MethodWebAuthn || e.Status != StatusActive || !result.UserVerified || trim(result.CredentialID) != e.CredentialID || trim(result.RelyingParty) != e.RelyingParty {
		return state, nil, ErrInvalid
	}
	if e.SignCount > 0 && result.SignCount <= e.SignCount {
		return state, nil, ErrReplay
	}
	next := state.Clone()
	next.Version++
	next.Enrollments[i].SignCount = result.SignCount
	next.Enrollments[i].LastVerifiedAt = m.now()
	next.Enrollments[i].UpdatedAt = m.now()
	next.Enrollments[i].Version++
	return next, []audit.Event{m.event("mfa.webauthn_verified", next.Enrollments[i], actor, next.Version)}, nil
}
func (m *Machine) transition(state State, id string, from, to Status, action, actor string) (State, []audit.Event, error) {
	i := index(state, id)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	if state.Enrollments[i].Status != from {
		return state, nil, ErrInvalid
	}
	next := state.Clone()
	next.Version++
	next.Enrollments[i].Status = to
	next.Enrollments[i].Version++
	next.Enrollments[i].UpdatedAt = m.now()
	return next, []audit.Event{m.event(action, next.Enrollments[i], actor, next.Version)}, nil
}
func (m *Machine) event(action string, e Enrollment, actor string, version uint64) audit.Event {
	return audit.Event{Category: audit.CategoryMFA, Action: action, Outcome: audit.OutcomeSuccess, TenantID: e.TenantID, Actor: audit.Identity{ID: actor, TenantID: e.TenantID}, Subject: audit.Identity{Type: "user", ID: e.AccountID, TenantID: e.TenantID}, Resource: audit.Resource{Type: "mfa_enrollment", ID: e.ID, TenantID: e.TenantID}, StateVersion: version, At: m.now()}
}
func (m *Machine) denied(action string, e Enrollment, actor string, err error) audit.Event {
	value := m.event(action, e, actor, 0)
	value.Outcome = audit.OutcomeDenied
	value.Code = sdkerr.CodeOf(err)
	return value
}
func index(s State, id string) int {
	for i := range s.Enrollments {
		if s.Enrollments[i].ID == trim(id) {
			return i
		}
	}
	return -1
}
func trim(v string) string { return strings.TrimSpace(v) }
