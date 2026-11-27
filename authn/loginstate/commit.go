package loginstate

import (
	"context"
	"encoding/hex"
	"time"
)

// Scope contains only trusted internal identifiers. It is repeated on every
// guard so host implementations cannot accidentally compare global ID keys.
type Scope struct {
	Issuer    string `json:"issuer"`
	TenantID  string `json:"tenant_id"`
	SubjectID string `json:"subject_id"`
}

func (s Scope) Validate() error {
	if !validID(s.Issuer) || !validID(s.TenantID) || !validID(s.SubjectID) {
		return ErrStateInvalid
	}
	return nil
}

func (b Binding) Scope() Scope {
	return Scope{Issuer: b.Issuer, TenantID: b.TenantID, SubjectID: b.SubjectID}
}

type AggregateKind string

const (
	AccountSecurity     AggregateKind = "account_security"
	AdmissionGroup      AggregateKind = "admission_group"
	SessionAggregate    AggregateKind = "session"
	FamilyAggregate     AggregateKind = "family"
	TokenAggregate      AggregateKind = "token"
	AuthorizationProof  AggregateKind = "authorization_proof"
	ClientPolicy        AggregateKind = "client_policy"
	OAuthAggregate      AggregateKind = "oauth"
	ClientRegistration  AggregateKind = "client_registration"
	RevocationAuthority AggregateKind = "revocation_authority"
)

// VersionGuard applies to both reads and writes. Version zero is valid only
// with Exists=false: this represents an absent key, including an empty admission
// group. The host must atomically guard absence against concurrent insertion.
type VersionGuard struct {
	Scope   Scope         `json:"scope"`
	Kind    AggregateKind `json:"kind"`
	ID      string        `json:"id"`
	Exists  bool          `json:"exists"`
	Version uint64        `json:"version"`
}

func (g VersionGuard) Validate() error {
	if g.Scope.Validate() != nil || !validID(g.ID) || (g.Exists && g.Version == 0) || (!g.Exists && g.Version != 0) {
		return ErrStateInvalid
	}
	switch g.Kind {
	case AccountSecurity, AdmissionGroup, SessionAggregate, FamilyAggregate, TokenAggregate, AuthorizationProof, ClientPolicy, RevocationAuthority, OAuthAggregate, ClientRegistration:
		return nil
	default:
		return ErrStateInvalid
	}
}

// ReadGuard is rechecked using trusted COMMIT time, not merely plan time. All
// account/client/app enablement facts must still be true. NotAfter is exclusive.
// ExpectedVersions must additionally protect the records supplying these facts.
type ReadGuard struct {
	Binding            Binding   `json:"binding"`
	AccountEnabled     bool      `json:"account_enabled"`
	ClientEnabled      bool      `json:"client_enabled"`
	AppEnabled         bool      `json:"app_enabled"`
	CurrentAuthVersion uint64    `json:"current_auth_version"`
	NotAfter           time.Time `json:"not_after"`
}

func (g ReadGuard) Validate(now time.Time) error {
	if now.IsZero() || g.Binding.Validate() != nil || g.NotAfter.IsZero() {
		return ErrStateInvalid
	}
	if g.CurrentAuthVersion != g.Binding.AuthVersion {
		return ErrVersionStale
	}
	if !g.AccountEnabled || !g.ClientEnabled || !g.AppEnabled || !now.Before(g.NotAfter) {
		return ErrSessionInactive
	}
	return nil
}

type OperationKind string

const (
	Login           OperationKind = "login"
	Refresh         OperationKind = "refresh"
	RevokeSession   OperationKind = "revoke_session"
	RevokeGroup     OperationKind = "revoke_group"
	RevokeApp       OperationKind = "revoke_app"
	RevokeOthers    OperationKind = "revoke_others"
	RevokeAllOthers OperationKind = "revoke_all_others"
	RevokeSubject   OperationKind = "revoke_subject"
	Touch           OperationKind = "touch"
)

// PlanMetadata is the common, non-secret portion of an atomic lifecycle plan.
// RequestFingerprint is a SHA-256 hex digest of the host's canonical request,
// never a raw request body. It is NOT authentication or a trusted proof.
type PlanMetadata struct {
	SchemaVersion      uint32         `json:"schema_version"`
	OperationID        string         `json:"operation_id"`
	Kind               OperationKind  `json:"kind"`
	Scope              Scope          `json:"scope"`
	RequestFingerprint string         `json:"request_fingerprint"`
	CreatedAt          time.Time      `json:"created_at"`
	ExpectedVersions   []VersionGuard `json:"expected_versions"`
	ReadGuards         []ReadGuard    `json:"read_guards,omitempty"`
}

// Validate checks structural integrity only. Command-specific planners must
// enforce required guard coverage, authorization and state transitions. In
// particular revoke operations must remain possible after a login expires.
func (m PlanMetadata) Validate() error {
	if m.SchemaVersion != SchemaVersion || !validID(m.OperationID) || m.Scope.Validate() != nil || !validDigest(m.RequestFingerprint) || m.CreatedAt.IsZero() || len(m.ExpectedVersions) == 0 {
		return ErrStateInvalid
	}
	switch m.Kind {
	case Login, Refresh, RevokeSession, RevokeGroup, RevokeApp, RevokeOthers, RevokeAllOthers, RevokeSubject, Touch:
	default:
		return ErrStateInvalid
	}
	type key struct {
		kind AggregateKind
		id   string
	}
	seen := map[key]bool{}
	for _, g := range m.ExpectedVersions {
		k := key{g.Kind, g.ID}
		if g.Validate() != nil || g.Scope != m.Scope || seen[k] {
			return ErrStateInvalid
		}
		seen[k] = true
	}
	for _, g := range m.ReadGuards {
		if g.Binding.Scope() != m.Scope {
			return ErrStateInvalid
		}
		if err := g.Validate(m.CreatedAt); err != nil {
			return err
		}
	}
	return nil
}

func (m PlanMetadata) Clone() PlanMetadata {
	m.ExpectedVersions = append([]VersionGuard(nil), m.ExpectedVersions...)
	m.ReadGuards = append([]ReadGuard(nil), m.ReadGuards...)
	return m
}

type CommitStatus string

const (
	Committed   CommitStatus = "committed"
	Conflict    CommitStatus = "conflict"
	Rejected    CommitStatus = "rejected"
	Unavailable CommitStatus = "unavailable"
	Unknown     CommitStatus = "unknown"
)

// CommitReceipt is a host result, never accepted from a client. PlanDigest
// binds it to the COMPLETE finalized plan including mutations/events. Committed
// means all guards, state changes and audit/outbox were committed atomically.
// Replayed means the operation already committed; it never authorizes returning
// candidate secrets or issuing a second token pair.
type CommitReceipt struct {
	OperationID string       `json:"operation_id"`
	PlanDigest  string       `json:"plan_digest"`
	Status      CommitStatus `json:"status"`
	CommittedAt time.Time    `json:"committed_at,omitempty"`
	Replayed    bool         `json:"replayed,omitempty"`
}

// CheckPublication allows only a fresh, definitely committed operation. A
// transport error/unknown outcome must be resolved by Lookup before proceeding.
func (r CommitReceipt) CheckPublication(m PlanMetadata, planDigest string) error {
	if m.Validate() != nil || !validDigest(planDigest) || r.OperationID != m.OperationID || r.PlanDigest != planDigest {
		return ErrCommitUnknown
	}
	switch r.Status {
	case Committed:
		if r.CommittedAt.IsZero() || r.CommittedAt.Before(m.CreatedAt) {
			return ErrCommitUnknown
		}
		if r.Replayed {
			return ErrReauthenticationRequired
		}
		return nil
	case Conflict:
		return ErrCommitConflict
	case Rejected:
		return ErrReauthenticationRequired
	case Unavailable:
		return ErrUnavailable
	default:
		return ErrCommitUnknown
	}
}

// OperationLookup must use the same scope and fingerprint as the original
// command; missing/unknown results must never be interpreted as a rollback.
type OperationLookup struct {
	Scope              Scope
	OperationID        string
	RequestFingerprint string
}

func (q OperationLookup) Validate() error {
	if q.Scope.Validate() != nil || !validID(q.OperationID) || !validDigest(q.RequestFingerprint) {
		return ErrStateInvalid
	}
	return nil
}

// OperationReader is provided by the host over its authoritative operation log.
// It returns ErrCommitUnknown for unresolved/missing outcomes and must not leak
// operations across scopes or return tokens/secrets.
type OperationReader interface {
	LookupOperation(context.Context, OperationLookup) (CommitReceipt, error)
}

func validDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}
