// Package recovery models account recovery as a pure state machine.
package recovery

import (
	"authz-sdk/audit"
	"authz-sdk/sdkerr"
	"strings"
	"time"
)

type Status string

const (
	StatusPending   Status = "pending"
	StatusVerified  Status = "verified"
	StatusApproved  Status = "approved"
	StatusReplacing Status = "replacing_credential"
	StatusCompleted Status = "completed"
	StatusCancelled Status = "cancelled"
	StatusExpired   Status = "expired"
)

type Request struct {
	ID                        string    `json:"id"`
	TenantID                  string    `json:"tenant_id"`
	AccountID                 string    `json:"account_id"`
	RequiredFactors           []string  `json:"required_factors"`
	VerifiedFactors           []string  `json:"verified_factors"`
	RequireApproval           bool      `json:"require_approval"`
	Status                    Status    `json:"status"`
	ReplacementCredentialKind string    `json:"replacement_credential_kind,omitempty"`
	ExpiresAt                 time.Time `json:"expires_at"`
	CreatedAt                 time.Time `json:"created_at"`
	UpdatedAt                 time.Time `json:"updated_at"`
	Version                   uint64    `json:"version"`
}
type State struct {
	Version  uint64    `json:"version"`
	Requests []Request `json:"requests,omitempty"`
}

func (s State) Clone() State {
	o := s
	o.Requests = append([]Request(nil), s.Requests...)
	for i := range o.Requests {
		o.Requests[i].RequiredFactors = append([]string(nil), o.Requests[i].RequiredFactors...)
		o.Requests[i].VerifiedFactors = append([]string(nil), o.Requests[i].VerifiedFactors...)
	}
	return o
}

type EffectType string

const (
	EffectBumpAuthVersion   EffectType = "bump_auth_version"
	EffectRevokeSessions    EffectType = "revoke_sessions"
	EffectRevokeCredentials EffectType = "revoke_recovery_credentials"
	EffectReplaceCredential EffectType = "replace_credential"
)

type Effect struct {
	Type           EffectType `json:"type"`
	TenantID       string     `json:"tenant_id"`
	AccountID      string     `json:"account_id"`
	RequestID      string     `json:"request_id"`
	CredentialKind string     `json:"credential_kind,omitempty"`
}

type CredentialReplacementProof struct {
	TenantID        string
	AccountID       string
	CredentialID    string
	CredentialKind  string
	PreviousVersion uint64
	NewVersion      uint64
	CompletedAt     time.Time
}

var (
	ErrInvalid       = sdkerr.New(sdkerr.CodeRecoveryInvalid, sdkerr.ClassInvalidArgument, "invalid account recovery operation")
	ErrNotFound      = sdkerr.New(sdkerr.CodeRecoveryInvalid, sdkerr.ClassNotFound, "account recovery request not found")
	ErrProofRequired = sdkerr.New(sdkerr.CodeRecoveryProofRequired, sdkerr.ClassFailedPrecondition, "credential replacement proof is required")
)

type Machine struct{ now func() time.Time }
type Option func(*Machine)

func WithClock(c func() time.Time) Option {
	return func(m *Machine) {
		if c != nil {
			m.now = c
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
func (m *Machine) Begin(s State, r Request, actor string) (State, []audit.Event, error) {
	r.ID, r.TenantID, r.AccountID = strings.TrimSpace(r.ID), strings.TrimSpace(r.TenantID), strings.TrimSpace(r.AccountID)
	r.RequiredFactors = unique(r.RequiredFactors)
	if r.ID == "" || r.TenantID == "" || r.AccountID == "" || len(r.RequiredFactors) == 0 || !m.now().Before(r.ExpiresAt) || idx(s, r.ID) >= 0 {
		return s, nil, ErrInvalid
	}
	r.Status = StatusPending
	r.Version = 1
	r.CreatedAt = m.now()
	r.UpdatedAt = m.now()
	n := s.Clone()
	n.Version++
	n.Requests = append(n.Requests, r)
	return n, []audit.Event{m.event("recovery.started", r, actor, n.Version)}, nil
}
func (m *Machine) VerifyFactor(s State, id, factor, actor string) (State, []audit.Event, error) {
	i := idx(s, id)
	if i < 0 {
		return s, nil, ErrNotFound
	}
	r := s.Requests[i]
	if r.Status != StatusPending || !m.now().Before(r.ExpiresAt) || !contains(r.RequiredFactors, factor) || contains(r.VerifiedFactors, factor) {
		return s, nil, ErrInvalid
	}
	n := s.Clone()
	n.Version++
	n.Requests[i].VerifiedFactors = append(n.Requests[i].VerifiedFactors, factor)
	if len(n.Requests[i].VerifiedFactors) == len(n.Requests[i].RequiredFactors) {
		if n.Requests[i].RequireApproval {
			n.Requests[i].Status = StatusVerified
		} else {
			n.Requests[i].Status = StatusApproved
		}
	}
	n.Requests[i].Version++
	n.Requests[i].UpdatedAt = m.now()
	return n, []audit.Event{m.event("recovery.factor_verified", n.Requests[i], actor, n.Version)}, nil
}
func (m *Machine) Approve(s State, id, actor string) (State, []audit.Event, error) {
	i := idx(s, id)
	if i < 0 {
		return s, nil, ErrNotFound
	}
	if s.Requests[i].Status != StatusVerified {
		return s, nil, ErrInvalid
	}
	return m.set(s, i, StatusApproved, "recovery.approved", actor)
}
func (m *Machine) Complete(s State, id, actor string) (State, []Effect, []audit.Event, error) {
	i := idx(s, id)
	if i < 0 {
		return s, nil, nil, ErrNotFound
	}
	return s, nil, []audit.Event{m.denied("recovery.complete", s.Requests[i], actor, ErrProofRequired)}, ErrProofRequired
}

func (m *Machine) PrepareCredentialReplacement(s State, id, credentialKind, actor string) (State, []Effect, []audit.Event, error) {
	i := idx(s, id)
	if i < 0 {
		return s, nil, nil, ErrNotFound
	}
	r := s.Requests[i]
	credentialKind = strings.TrimSpace(credentialKind)
	if r.Status != StatusApproved || !m.now().Before(r.ExpiresAt) || (credentialKind != "password" && credentialKind != "passkey") {
		return s, nil, nil, ErrInvalid
	}
	n, events, _ := m.set(s, i, StatusReplacing, "recovery.credential_replacement_requested", actor)
	n.Requests[i].ReplacementCredentialKind = credentialKind
	return n, []Effect{{Type: EffectReplaceCredential, TenantID: r.TenantID, AccountID: r.AccountID, RequestID: r.ID, CredentialKind: credentialKind}}, events, nil
}

func (m *Machine) ConfirmCredentialReplacement(s State, id string, proof CredentialReplacementProof, actor string) (State, []Effect, []audit.Event, error) {
	i := idx(s, id)
	if i < 0 {
		return s, nil, nil, ErrNotFound
	}
	r := s.Requests[i]
	if r.Status != StatusReplacing || !m.now().Before(r.ExpiresAt) || proof.TenantID != r.TenantID || proof.AccountID != r.AccountID || strings.TrimSpace(proof.CredentialID) == "" || proof.CredentialKind != r.ReplacementCredentialKind || proof.NewVersion <= proof.PreviousVersion || proof.CompletedAt.IsZero() || proof.CompletedAt.Before(r.UpdatedAt) || proof.CompletedAt.After(m.now()) {
		return s, nil, []audit.Event{m.denied("recovery.credential_replacement_confirm", r, actor, ErrProofRequired)}, ErrProofRequired
	}
	n, events, _ := m.set(s, i, StatusCompleted, "recovery.completed", actor)
	effects := []Effect{{Type: EffectBumpAuthVersion, TenantID: r.TenantID, AccountID: r.AccountID, RequestID: r.ID}, {Type: EffectRevokeSessions, TenantID: r.TenantID, AccountID: r.AccountID, RequestID: r.ID}, {Type: EffectRevokeCredentials, TenantID: r.TenantID, AccountID: r.AccountID, RequestID: r.ID}}
	return n, effects, events, nil
}
func (m *Machine) Cancel(s State, id, actor string) (State, []audit.Event, error) {
	i := idx(s, id)
	if i < 0 {
		return s, nil, ErrNotFound
	}
	if s.Requests[i].Status == StatusCompleted || s.Requests[i].Status == StatusCancelled {
		return s, nil, ErrInvalid
	}
	return m.set(s, i, StatusCancelled, "recovery.cancelled", actor)
}

func (m *Machine) Expire(s State, id, actor string) (State, []audit.Event, error) {
	i := idx(s, id)
	if i < 0 {
		return s, nil, ErrNotFound
	}
	status := s.Requests[i].Status
	if (status != StatusPending && status != StatusVerified && status != StatusApproved && status != StatusReplacing) || m.now().Before(s.Requests[i].ExpiresAt) {
		return s, nil, ErrInvalid
	}
	return m.set(s, i, StatusExpired, "recovery.expired", actor)
}
func (m *Machine) set(s State, i int, status Status, action, actor string) (State, []audit.Event, error) {
	n := s.Clone()
	n.Version++
	n.Requests[i].Status = status
	n.Requests[i].Version++
	n.Requests[i].UpdatedAt = m.now()
	return n, []audit.Event{m.event(action, n.Requests[i], actor, n.Version)}, nil
}
func (m *Machine) event(action string, r Request, actor string, v uint64) audit.Event {
	return audit.Event{Category: audit.CategoryRecovery, Action: action, Outcome: audit.OutcomeSuccess, TenantID: r.TenantID, Actor: audit.Identity{ID: actor, TenantID: r.TenantID}, Subject: audit.Identity{Type: "user", ID: r.AccountID, TenantID: r.TenantID}, Resource: audit.Resource{Type: "account_recovery", ID: r.ID, TenantID: r.TenantID}, StateVersion: v, At: m.now()}
}
func (m *Machine) denied(action string, r Request, actor string, err error) audit.Event {
	value := m.event(action, r, actor, 0)
	value.Outcome = audit.OutcomeDenied
	value.Code = sdkerr.CodeOf(err)
	return value
}
func idx(s State, id string) int {
	for i := range s.Requests {
		if s.Requests[i].ID == strings.TrimSpace(id) {
			return i
		}
	}
	return -1
}
func unique(v []string) []string {
	out := []string{}
	for _, x := range v {
		x = strings.TrimSpace(x)
		if x != "" && !contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}
func contains(v []string, x string) bool {
	for _, y := range v {
		if y == x {
			return true
		}
	}
	return false
}
