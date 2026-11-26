// Package sharing publishes explicitly scoped anonymous and link-based access.
// Visitors never become user/service principals. Persistence and publication
// approval belong to the host; all access checks re-read current publication.
package sharing

import (
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/embedded"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/sdkerr"
	"github.com/watertreestar/authz-sdk/ticket"
	"github.com/watertreestar/authz-sdk/transition"
)

var (
	ErrInvalid     = sdkerr.New("sharing.invalid", sdkerr.ClassInvalidArgument, "invalid publication request or state")
	ErrDenied      = sdkerr.New("sharing.denied", sdkerr.ClassPermissionDenied, "publication access denied")
	ErrCredential  = sdkerr.New("sharing.credential", sdkerr.ClassUnauthenticated, "share credential rejected")
	ErrConflict    = sdkerr.New("sharing.conflict", sdkerr.ClassConflict, "publication state changed")
	ErrUnavailable = sdkerr.New("sharing.unavailable", sdkerr.ClassUnavailable, "publication storage unavailable")
)

type Scope struct{ Issuer, TenantID, AppID string }

func (s Scope) Validate() error {
	if !ticket.ValidID(s.Issuer) || !ticket.ValidID(s.TenantID) || !ticket.ValidID(s.AppID) {
		return ErrInvalid
	}
	return nil
}

type Mode string

const (
	Anonymous Mode = "anonymous"
	Link      Mode = "link"
)

type AccessMode string

const (
	ReadOnly  AccessMode = "read_only"
	ReadWrite AccessMode = "read_write"
)

type Operation string

const (
	Read  Operation = "read"
	Write Operation = "write"
)

type Status string

const (
	Active  Status = "active"
	Paused  Status = "paused"
	Revoked Status = "revoked"
)

// Operation is trusted semantic classification, not inferred from the name or
// supplied by the visitor. Resource points at a server-defined published view.
type Capability struct {
	Permission string            `json:"permission"`
	Resource   resource.Resource `json:"resource"`
	Operation  Operation         `json:"operation"`
}
type Specification struct {
	Mode           Mode
	Access         AccessMode // Publish/Revise default an empty value to ReadOnly.
	Capabilities   []Capability
	ParentOrigins  []string      // empty means frame-ancestors 'none'; direct access remains possible
	AllowAnyParent bool          // explicit opt-in to any HTTPS parent, exclusive with ParentOrigins
	ExpiresAt      time.Time     // zero explicitly permits continued publication until revoked
	GrantTTL       time.Duration // short credential lifetime, default 5 minutes, at most 1 hour
}

func (s Specification) Clone() Specification {
	s.Capabilities = cloneCaps(s.Capabilities)
	s.ParentOrigins = slices.Clone(s.ParentOrigins)
	return s
}
func (s Specification) normalized() Specification {
	s = s.Clone()
	if s.Access == "" {
		s.Access = ReadOnly
	}
	if s.GrantTTL == 0 {
		s.GrantTTL = 5 * time.Minute
	}
	return s
}
func (s Specification) Validate(scope Scope) error {
	if scope.Validate() != nil || (s.Mode != Anonymous && s.Mode != Link) || (s.Access != ReadOnly && s.Access != ReadWrite) || s.GrantTTL <= 0 || s.GrantTTL > time.Hour {
		return ErrInvalid
	}
	if _, err := embedded.FrameAncestors(s.ParentOrigins); err != nil {
		return ErrInvalid
	}
	if s.AllowAnyParent && len(s.ParentOrigins) != 0 {
		return ErrInvalid
	}
	if err := validateCaps(s.Capabilities, scope); err != nil {
		return err
	}
	if s.Access == ReadOnly {
		for _, c := range s.Capabilities {
			if c.Operation != Read {
				return ErrDenied
			}
		}
	}
	return nil
}

type Publication struct {
	ID                   string
	Scope                Scope
	Version              uint64
	Status               Status
	Specification        Specification
	CreatedAt, UpdatedAt time.Time
	Link                 *ticket.Record // current link only; old IDs MUST NOT resolve to this new link
}

func (p Publication) Clone() Publication {
	p.Specification = p.Specification.Clone()
	if p.Link != nil {
		r := *p.Link
		p.Link = &r
	}
	return p
}
func (p Publication) Validate() error {
	if !ticket.ValidID(p.ID) || p.Version == 0 || p.Specification.Validate(p.Scope) != nil || p.CreatedAt.IsZero() || p.UpdatedAt.Before(p.CreatedAt) || (p.Status != Active && p.Status != Paused && p.Status != Revoked) || (!p.Specification.ExpiresAt.IsZero() && !p.Specification.ExpiresAt.After(p.CreatedAt)) {
		return ErrInvalid
	}
	if p.Specification.Mode == Anonymous {
		if p.Link != nil {
			return ErrInvalid
		}
	} else if p.Link == nil || p.Link.Validate() != nil || p.Link.Kind != ticket.PersistentAccess || p.Link.Status != ticket.Active || !p.Link.ExpiresAt.IsZero() || p.Link.Binding != binding(p, "sharing.link") || p.Link.IssuedAt.Before(p.CreatedAt) || p.Link.IssuedAt.After(p.UpdatedAt) {
		return ErrInvalid
	}
	return nil
}
func (p Publication) live(now time.Time) bool {
	return p.Validate() == nil && p.Status == Active && !now.IsZero() && !now.Before(p.UpdatedAt) && (p.Specification.ExpiresAt.IsZero() || now.Before(p.Specification.ExpiresAt))
}
func binding(p Publication, purpose string) ticket.Binding {
	return ticket.Binding{Scope: ticket.Scope{Issuer: p.Scope.Issuer, TenantID: p.Scope.TenantID, AppID: p.Scope.AppID, ClientID: "sharing"}, SubjectID: "publication:" + p.ID, Purpose: purpose, ResourceID: p.ID}
}

type Grant struct {
	Credential                               ticket.Record
	PublicationID, PublicationDigest, LinkID string
	Capabilities                             []Capability
}

func (g Grant) Clone() Grant { g.Capabilities = cloneCaps(g.Capabilities); return g }
func (g Grant) validate(p Publication) error {
	d, err := transition.Fingerprint(p)
	if err != nil || p.Link == nil || g.Credential.Validate() != nil || g.Credential.Kind != ticket.Access || g.Credential.Binding != binding(p, "sharing.access") || g.PublicationID != p.ID || g.PublicationDigest != d || g.LinkID != p.Link.ID || g.Credential.IssuedAt.Before(p.UpdatedAt) || validateCaps(g.Capabilities, p.Scope) != nil || !subset(p.Specification.Capabilities, g.Capabilities) || g.Credential.ExpiresAt.After(g.Credential.IssuedAt.Add(p.Specification.GrantTTL)) || (!p.Specification.ExpiresAt.IsZero() && g.Credential.ExpiresAt.After(p.Specification.ExpiresAt)) {
		return ErrCredential
	}
	return nil
}

// View is safe for management/visitor metadata: no credential digest or secret.
type View struct {
	ID                   string
	Scope                Scope
	Version              uint64
	Status               Status
	Specification        Specification
	CreatedAt, UpdatedAt time.Time
}

func (p Publication) View() View {
	return View{p.ID, p.Scope, p.Version, p.Status, p.Specification.Clone(), p.CreatedAt, p.UpdatedAt}
}

type Authorization struct {
	PublicationID, CredentialID string
	Scope                       Scope
	Version                     uint64
	Mode                        Mode
	Access                      AccessMode
	ExpiresAt                   time.Time
	Capabilities                []Capability
}

func authorization(p Publication, id string, expiry time.Time, caps []Capability) Authorization {
	return Authorization{p.ID, id, p.Scope, p.Version, p.Specification.Mode, p.Specification.Access, expiry, cloneCaps(caps)}
}
func cloneCaps(c []Capability) []Capability { return slices.Clone(c) } // valid capabilities always have nil Attributes
func validateCaps(caps []Capability, scope Scope) error {
	if len(caps) == 0 || len(caps) > 64 {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, c := range caps {
		if !ticket.ValidID(c.Permission) || strings.Contains(c.Permission, "*") || (c.Operation != Read && c.Operation != Write) || c.Resource.Validate() != nil || c.Resource.Attributes != nil || c.Resource.TenantID != scope.TenantID || c.Resource.AppID != scope.AppID {
			return ErrInvalid
		}
		for _, f := range []string{c.Resource.Scheme, c.Resource.Kind, c.Resource.ID, c.Resource.Namespace, c.Resource.ProjectID, c.Resource.Name} {
			if f != "" && (!ticket.ValidID(f) || strings.Contains(f, "*")) {
				return ErrInvalid
			}
		}
		d, _ := transition.Fingerprint(c)
		if seen[d] {
			return ErrInvalid
		}
		seen[d] = true
	}
	return nil
}
func contains(caps []Capability, c Capability) bool {
	c.Resource.Attributes = nil
	for _, v := range caps {
		if reflect.DeepEqual(v, c) {
			return true
		}
	}
	return false
}
func subset(outer, inner []Capability) bool {
	for _, c := range inner {
		if !contains(outer, c) {
			return false
		}
	}
	return true
}
