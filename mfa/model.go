// Package mfa models multi-factor enrollment and verification without storing
// secret material or performing persistence and network operations.
package mfa

import "time"

type Method string
type Status string

const (
	MethodTOTP     Method = "totp"
	MethodWebAuthn Method = "webauthn"

	StatusPending   Status = "pending"
	StatusActive    Status = "active"
	StatusSuspended Status = "suspended"
	StatusRevoked   Status = "revoked"
)

type TOTPParameters struct {
	Digits    int    `json:"digits"`
	Period    uint   `json:"period"`
	Algorithm string `json:"algorithm"`
	Skew      uint   `json:"skew"`
}

type Enrollment struct {
	ID             string         `json:"id"`
	TenantID       string         `json:"tenant_id"`
	AccountID      string         `json:"account_id"`
	Method         Method         `json:"method"`
	Status         Status         `json:"status"`
	SecretRef      string         `json:"secret_ref,omitempty"`
	CredentialID   string         `json:"credential_id,omitempty"`
	PublicKeyRef   string         `json:"public_key_ref,omitempty"`
	RelyingParty   string         `json:"relying_party,omitempty"`
	ChallengeID    string         `json:"challenge_id,omitempty"`
	SignCount      uint32         `json:"sign_count,omitempty"`
	TOTP           TOTPParameters `json:"totp,omitempty"`
	LastTimestep   int64          `json:"last_timestep,omitempty"`
	Version        uint64         `json:"version"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
	LastVerifiedAt time.Time      `json:"last_verified_at,omitempty"`
}

type State struct {
	Version     uint64       `json:"version"`
	Enrollments []Enrollment `json:"enrollments,omitempty"`
}

func (s State) Clone() State {
	out := s
	out.Enrollments = append([]Enrollment(nil), s.Enrollments...)
	return out
}

type WebAuthnResult struct {
	CredentialID string
	RelyingParty string
	SignCount    uint32
	UserVerified bool
}

type RegistrationResult struct {
	CredentialID string
	PublicKeyRef string
	RelyingParty string
	ChallengeID  string
	SignCount    uint32
	UserVerified bool
	Attestation  AttestationEvidence
}

// AttestationEvidence records only the host adapter's verification result and
// stable references. It must never contain the attestation object or private
// key material.
type AttestationEvidence struct {
	Verified       bool      `json:"verified"`
	Format         string    `json:"format,omitempty"`
	TrustAnchorID  string    `json:"trust_anchor_id,omitempty"`
	VerificationID string    `json:"verification_id"`
	VerifiedAt     time.Time `json:"verified_at"`
}

// WebAuthnVerifier is implemented by the host's WebAuthn ceremony adapter.
// Its result is consumed by Machine.ApplyWebAuthnResult.
type WebAuthnVerifier interface {
	VerifyWebAuthn(enrollment Enrollment, ceremonyResponse any) (WebAuthnResult, error)
}

type WebAuthnRegistrationVerifier interface {
	VerifyRegistration(enrollment Enrollment, ceremonyResponse any) (RegistrationResult, error)
}
