// Package trusteddevice manages revocable device-possession credentials. Trust
// is an online risk signal, never a user login, MFA proof or safe window.
package trusteddevice

import (
	"slices"
	"time"

	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/safewindow"
	"github.com/watertreestar/authz-sdk/sdkerr"
	"github.com/watertreestar/authz-sdk/ticket"
	"github.com/watertreestar/authz-sdk/transition"
)

const EnrollmentScene = "trusted-device.enroll"

var (
	ErrInvalid     = sdkerr.New("device.invalid", sdkerr.ClassInvalidArgument, "invalid trusted device state")
	ErrDenied      = sdkerr.New("device.denied", sdkerr.ClassUnauthenticated, "device trust rejected")
	ErrConflict    = sdkerr.New("device.conflict", sdkerr.ClassConflict, "trusted device state changed")
	ErrUnavailable = sdkerr.New("device.unavailable", sdkerr.ClassUnavailable, "trusted device storage unavailable")
)

// Owner.SubjectID is the internal account-system-qualified ID, not a browser
// user ID. Trust never crosses issuer, tenant, application, client or subject.
type Owner struct {
	Scope     ticket.Scope
	SubjectID string
}

func (o Owner) Validate() error {
	if o.Scope.Validate() != nil || !ticket.ValidID(o.SubjectID) {
		return ErrInvalid
	}
	return nil
}
func OwnerOf(b loginstate.Binding) (Owner, error) {
	if b.Validate() != nil {
		return Owner{}, ErrInvalid
	}
	o := Owner{ticket.Scope{Issuer: b.Issuer, TenantID: b.TenantID, AppID: b.AppID, ClientID: b.ClientID}, b.SubjectID}
	return o, o.Validate()
}

// Policy changes must advance Version. Full policy fingerprints additionally
// invalidate existing credentials if a host accidentally omits that increment.
type Policy struct {
	Scope            ticket.Scope
	Version          uint64
	Enabled          bool
	TTL, ProofMaxAge time.Duration
	MinimumAssurance int
	RequiredMethods  []authn.AuthMethod
}

func (p Policy) Validate() error {
	if p.Scope.Validate() != nil || p.Version == 0 || p.TTL <= 0 || p.TTL > 365*24*time.Hour || p.ProofMaxAge <= 0 || p.ProofMaxAge > 10*time.Minute || p.MinimumAssurance < 2 || len(p.RequiredMethods) == 0 {
		return ErrInvalid
	}
	return p.proofPolicy().Validate()
}
func (p Policy) Clone() Policy { p.RequiredMethods = slices.Clone(p.RequiredMethods); return p }
func (p Policy) proofPolicy() safewindow.Policy {
	return safewindow.Policy{Issuer: p.Scope.Issuer, TenantID: p.Scope.TenantID, AppID: p.Scope.AppID, ClientID: p.Scope.ClientID, Scene: EnrollmentScene, Version: p.Version, Enabled: p.Enabled, WindowTTL: p.ProofMaxAge, ProofMaxAge: p.ProofMaxAge, MinimumAssurance: p.MinimumAssurance, RequiredMethods: slices.Clone(p.RequiredMethods)}
}

// Record contains only a digest. DeviceID/Label describe the device, but their
// possession alone never establishes trust. The record outlives a login session.
type Record struct {
	Credential                             ticket.Record
	DeviceID, Label, ProofID, PolicyDigest string
	AuthVersion, ClientPolicyVersion       uint64
}

func (r Record) Validate() error {
	if r.Credential.Validate() != nil || r.Credential.Kind != ticket.Access || !ticket.ValidID(r.DeviceID) || len(r.Label) > 128 || (r.Label != "" && !ticket.ValidID(r.Label)) || !ticket.ValidID(r.ProofID) || len(r.PolicyDigest) != 64 || r.AuthVersion == 0 || r.ClientPolicyVersion == 0 || r.Credential.Binding.Purpose != "device.trust" || r.Credential.Binding.ResourceID != r.DeviceID {
		return ErrInvalid
	}
	return nil
}
func (r Record) Owner() Owner {
	return Owner{r.Credential.Binding.Scope, r.Credential.Binding.SubjectID}
}
func binding(o Owner, deviceID string) ticket.Binding {
	return ticket.Binding{Scope: o.Scope, SubjectID: o.SubjectID, Purpose: "device.trust", ResourceID: deviceID}
}

// Snapshot is coherent current state. Login is required for enrollment/list/
// revocation; verification needs Security without requiring an active session.
// Proof MUST come from durable host verification, with EnrollmentScene, never
// from request JSON. Login.Security must equal Security when Login is present.
type Snapshot struct {
	Policy   Policy
	Security loginstate.SecurityState
	Login    *loginstate.Snapshot
	Proof    *safewindow.VerificationProof
	Device   *Record
}

func (s Snapshot) Clone() Snapshot {
	s.Policy = s.Policy.Clone()
	if s.Login != nil {
		v := *s.Login
		v.Token.Access = v.Token.Access.Clone()
		s.Login = &v
	}
	if s.Proof != nil {
		v := s.Proof.Clone()
		s.Proof = &v
	}
	if s.Device != nil {
		v := *s.Device
		s.Device = &v
	}
	return s
}
func validateOwner(s Snapshot, o Owner) error {
	sec := s.Security
	if o.Validate() != nil || s.Policy.Validate() != nil || s.Policy.Scope != o.Scope || sec.Scope.Issuer != o.Scope.Issuer || sec.Scope.TenantID != o.Scope.TenantID || sec.Scope.SubjectID != o.SubjectID || sec.AppID != o.Scope.AppID || sec.ClientID != o.Scope.ClientID || sec.AuthVersion == 0 || sec.AccountVersion == 0 || sec.ClientPolicyVersion == 0 {
		return ErrInvalid
	}
	if !sec.AccountEnabled || !sec.ClientEnabled || !sec.AppEnabled || !sec.UserSessionAllowed {
		return ErrDenied
	}
	return nil
}
func validateLogin(s Snapshot, a loginstate.Access, now time.Time) (loginstate.Evaluation, error) {
	o, err := OwnerOf(a.Binding)
	if err != nil {
		return loginstate.Evaluation{}, err
	}
	if err = validateOwner(s, o); err != nil {
		return loginstate.Evaluation{}, err
	}
	if s.Login == nil || s.Login.Security != s.Security {
		return loginstate.Evaluation{}, ErrInvalid
	}
	return loginstate.EvaluateLifecycle(a, *s.Login, now)
}
func live(s Snapshot, r Record, now time.Time) bool {
	digest, err := transition.Fingerprint(s.Policy)
	return err == nil && r.Validate() == nil && validateOwner(s, r.Owner()) == nil && s.Policy.Enabled && r.PolicyDigest == digest && r.AuthVersion == s.Security.AuthVersion && r.ClientPolicyVersion == s.Security.ClientPolicyVersion && r.Credential.Status == ticket.Active && !now.Before(r.Credential.IssuedAt) && now.Before(r.Credential.ExpiresAt)
}

// Info is the secret-free device-management view. Trust is computed at read
// time; expiry needs no background job and does not automatically emit an event.
type Info struct {
	ID, DeviceID, Label string
	IssuedAt, ExpiresAt time.Time
	Revoked, Trusted    bool
}

func info(s Snapshot, r Record, now time.Time) Info {
	return Info{r.Credential.ID, r.DeviceID, r.Label, r.Credential.IssuedAt, r.Credential.ExpiresAt, r.Credential.Status == ticket.Revoked, live(s, r, now)}
}
