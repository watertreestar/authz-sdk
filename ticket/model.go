// Package ticket provides scoped opaque credentials and atomic single-use
// business tickets. Persistence and business authorization belong to the host.
package ticket

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

const SchemaVersion uint32 = 1

type Kind string

const (
	SingleUse Kind = "single_use"
	Access    Kind = "access"
	// PersistentAccess is explicitly revocable, reusable access whose expiry
	// may be unset. Domain services must still enforce current owner policy.
	PersistentAccess Kind = "persistent_access"
)

type Status string

const (
	Active   Status = "active"
	Consumed Status = "consumed"
	Revoked  Status = "revoked"
)

var (
	ErrInvalid     = sdkerr.New("ticket.invalid", sdkerr.ClassInvalidArgument, "invalid ticket input")
	ErrDenied      = sdkerr.New("ticket.denied", sdkerr.ClassUnauthenticated, "ticket rejected")
	ErrReplay      = sdkerr.New("ticket.replay", sdkerr.ClassConflict, "ticket already consumed")
	ErrConflict    = sdkerr.New("ticket.conflict", sdkerr.ClassConflict, "ticket state changed")
	ErrUnavailable = sdkerr.New("ticket.unavailable", sdkerr.ClassUnavailable, "ticket storage unavailable")
)

type Scope struct {
	Issuer   string `json:"issuer"`
	TenantID string `json:"tenant_id"`
	AppID    string `json:"app_id"`
	ClientID string `json:"client_id"`
}

func (s Scope) Validate() error {
	for _, v := range []string{s.Issuer, s.TenantID, s.AppID, s.ClientID} {
		if !ValidID(v) {
			return ErrInvalid
		}
	}
	return nil
}

// Binding is trusted policy, not arbitrary browser-supplied claims. ResourceID
// is an exact identifier (a canonical resource URI is suitable), never a glob.
type Binding struct {
	Scope      Scope  `json:"scope"`
	SubjectID  string `json:"subject_id"`
	Purpose    string `json:"purpose"`
	ResourceID string `json:"resource_id"`
}

func (b Binding) Validate() error {
	if b.Scope.Validate() != nil || !ValidID(b.SubjectID) || !ValidID(b.Purpose) || !ValidID(b.ResourceID) {
		return ErrInvalid
	}
	return nil
}

// Record is safe to persist. The random secret exists only in a Draft and the
// eventual response, never in a record, plan, audit event or log.
type Record struct {
	SchemaVersion uint32    `json:"schema_version"`
	ID            string    `json:"id"`
	Version       uint64    `json:"version"`
	Binding       Binding   `json:"binding"`
	Kind          Kind      `json:"kind"`
	Digest        string    `json:"digest"`
	Status        Status    `json:"status"`
	IssuedAt      time.Time `json:"issued_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	ChangedAt     time.Time `json:"changed_at"`
}

func (r Record) Validate() error {
	if r.SchemaVersion != SchemaVersion || !validEncoded(r.ID, 16) || r.Version == 0 || r.Binding.Validate() != nil || !validEncoded(r.Digest, 32) || !validKind(r.Kind) || r.IssuedAt.IsZero() || !validExpiry(r.Kind, r.IssuedAt, r.ExpiresAt) || r.ChangedAt.Before(r.IssuedAt) {
		return ErrInvalid
	}
	if r.Status != Active && r.Status != Consumed && r.Status != Revoked {
		return ErrInvalid
	}
	if (r.Status == Active && !r.ChangedAt.Equal(r.IssuedAt)) || (r.Status == Consumed && (r.Kind != SingleUse || !r.ChangedAt.Before(r.ExpiresAt))) {
		return ErrInvalid
	}
	return nil
}

// Draft is process-local and single-attempt. Persist must atomically save the
// exact Record and required guards/events before returning nil. An ambiguous
// commit must return an error; Publish then never returns the candidate secret.
type Draft struct {
	mu        sync.Mutex
	record    Record
	raw       string
	attempted bool
}
type Issued struct {
	Value     string    `json:"value"`
	ID        string    `json:"id"`
	ExpiresAt time.Time `json:"expires_at"`
}

func Prepare(binding Binding, kind Kind, now, expires time.Time) (*Draft, error) {
	if binding.Validate() != nil || !validKind(kind) || now.IsZero() || !validExpiry(kind, now, expires) {
		return nil, ErrInvalid
	}
	id, err := RandomID()
	if err != nil {
		return nil, err
	}
	var secret [32]byte
	if _, err = rand.Read(secret[:]); err != nil {
		return nil, err
	}
	raw := "bt1." + id + "." + base64.RawURLEncoding.EncodeToString(secret[:])
	clear(secret[:])
	r := Record{SchemaVersion: SchemaVersion, ID: id, Version: 1, Binding: binding, Kind: kind, Digest: Hash(raw), Status: Active, IssuedAt: now, ExpiresAt: expires, ChangedAt: now}
	return &Draft{record: r, raw: raw}, nil
}
func (d *Draft) Record() Record {
	if d == nil {
		return Record{}
	}
	return d.record
}
func (d *Draft) Publish(persist func(Record) error) (Issued, error) {
	if d == nil || persist == nil {
		return Issued{}, ErrInvalid
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.attempted {
		return Issued{}, ErrReplay
	}
	d.attempted = true
	defer func() { d.raw = "" }()
	if err := persist(d.record); err != nil {
		return Issued{}, err
	}
	return Issued{Value: d.raw, ID: d.record.ID, ExpiresAt: d.record.ExpiresAt}, nil
}

func ID(raw string) (string, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[0] != "bt1" || !validEncoded(parts[1], 16) || !validEncoded(parts[2], 32) {
		return "", ErrDenied
	}
	return parts[1], nil
}
func Verify(r Record, raw string, expected Binding, now time.Time) error {
	id, err := ID(raw)
	if err != nil || r.Validate() != nil || expected.Validate() != nil || r.ID != id || r.Binding != expected || now.IsZero() || now.Before(r.IssuedAt) || (!r.ExpiresAt.IsZero() && !now.Before(r.ExpiresAt)) || r.Status != Active || subtle.ConstantTimeCompare([]byte(r.Digest), []byte(Hash(raw))) != 1 {
		return ErrDenied
	}
	return nil
}
func Use(r Record, raw string, expected Binding, now time.Time) (Record, error) {
	if err := Verify(r, raw, expected, now); err != nil {
		return Record{}, err
	}
	if r.Kind != SingleUse || r.Version == ^uint64(0) {
		return Record{}, ErrInvalid
	}
	r.Status = Consumed
	r.Version++
	r.ChangedAt = now
	return r, nil
}
func Revoke(r Record, now time.Time) (Record, error) {
	if r.Validate() != nil || now.IsZero() || now.Before(r.ChangedAt) || r.Status == Revoked || r.Version == ^uint64(0) {
		return Record{}, ErrInvalid
	}
	r.Status = Revoked
	r.Version++
	r.ChangedAt = now
	return r, nil
}
func Hash(raw string) string {
	h := sha256.Sum256([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(h[:])
}
func RandomID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}
func ValidID(s string) bool {
	return s != "" && len(s) <= 2048 && utf8.ValidString(s) && strings.TrimSpace(s) == s && !strings.ContainsFunc(s, unicode.IsControl)
}
func validEncoded(s string, n int) bool {
	b, e := base64.RawURLEncoding.Strict().DecodeString(s)
	return e == nil && len(b) == n && base64.RawURLEncoding.EncodeToString(b) == s
}

func validKind(k Kind) bool { return k == SingleUse || k == Access || k == PersistentAccess }
func validExpiry(k Kind, issued, expires time.Time) bool {
	return (k == PersistentAccess && expires.IsZero()) || expires.After(issued)
}
