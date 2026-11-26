// Package embedded implements short-lived, resource-scoped iframe access.
// It never creates a user login or trusts a browser-supplied user identity.
package embedded

import (
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/oauthflow"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/sdkerr"
	"github.com/watertreestar/authz-sdk/ticket"
	"github.com/watertreestar/authz-sdk/transition"
)

var (
	ErrInvalid     = sdkerr.New("embed.invalid", sdkerr.ClassInvalidArgument, "invalid embedded access request")
	ErrDenied      = sdkerr.New("embed.denied", sdkerr.ClassPermissionDenied, "embedded access denied")
	ErrCredential  = sdkerr.New("embed.credential", sdkerr.ClassUnauthenticated, "embedded credential rejected")
	ErrConflict    = sdkerr.New("embed.conflict", sdkerr.ClassConflict, "embedded access state changed")
	ErrUnavailable = sdkerr.New("embed.unavailable", sdkerr.ClassUnavailable, "embedded access unavailable")
)

// Capability grants exactly one action on exactly one resource. Empty sets and
// wildcards grant nothing. Resource.Attributes cannot be included in a grant.
type Capability struct {
	Permission string            `json:"permission"`
	Resource   resource.Resource `json:"resource"`
}

// Application is authoritative host configuration for an external application
// installed/approved in this target tenant. Enabled must reflect client,
// installation and grant status; ExpiresAt is their earliest expiry. Revisions
// of any such fact must change Version. SDK also binds the entire fingerprint.
type Application struct {
	Scope         ticket.Scope               `json:"scope"`
	Version       uint64                     `json:"version"`
	Enabled       bool                       `json:"enabled"`
	ExpiresAt     time.Time                  `json:"expires_at"`
	Client        oauthflow.ClientDefinition `json:"client"`
	Origin        string                     `json:"origin"`
	Audience      string                     `json:"audience"`
	ParentOrigins []string                   `json:"parent_origins"`
	Allowed       []Capability               `json:"allowed"`
	CodeTTL       time.Duration              `json:"code_ttl"`
	GrantTTL      time.Duration              `json:"grant_ttl"`
}

func (a Application) Validate() error {
	if a.Scope.Validate() != nil || a.Version == 0 || a.ExpiresAt.IsZero() || !ValidOrigin(a.Origin) || !ticket.ValidID(a.Audience) || a.CodeTTL <= 0 || a.CodeTTL > 5*time.Minute || a.GrantTTL <= 0 || a.GrantTTL > time.Hour || a.Client.ID != a.Scope.ClientID || a.Client.TenantID != a.Scope.TenantID || a.Client.AppID != a.Scope.AppID || a.Client.Version == 0 || a.Client.Type != oauthflow.ClientConfidential || !slices.Contains(a.Client.AllowedAudiences, a.Audience) || len(a.ParentOrigins) == 0 || len(a.ParentOrigins) > 32 {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, o := range a.ParentOrigins {
		if !ValidOrigin(o) || seen[o] {
			return ErrInvalid
		}
		seen[o] = true
	}
	if err := validCapabilities(a.Allowed, a.Scope); err != nil {
		return err
	}
	for _, c := range a.Allowed {
		if !slices.Contains(a.Client.AllowedScopes, c.Permission) {
			return ErrDenied
		}
	}
	return nil
}
func (a Application) eligible(now time.Time) error {
	if a.Validate() != nil || !a.Enabled || a.Client.Status != oauthflow.ClientActive || now.IsZero() || !now.Before(a.ExpiresAt) {
		return ErrDenied
	}
	return nil
}
func (a Application) Clone() Application {
	a.ParentOrigins = slices.Clone(a.ParentOrigins)
	a.Allowed = slices.Clone(a.Allowed)
	a.Client.AuthenticationMethods = slices.Clone(a.Client.AuthenticationMethods)
	a.Client.AllowedScopes = slices.Clone(a.Client.AllowedScopes)
	a.Client.AllowedAudiences = slices.Clone(a.Client.AllowedAudiences)
	a.Client.RedirectURIs = slices.Clone(a.Client.RedirectURIs)
	a.Client.GrantTypes = slices.Clone(a.Client.GrantTypes)
	return a
}

type Launch struct {
	Code            ticket.Record `json:"code"`
	AuthorityDigest string        `json:"authority_digest"`
	ParentOrigin    string        `json:"parent_origin"`
	FrameID         string        `json:"frame_id"`
	CodeChallenge   string        `json:"code_challenge"`
	Capabilities    []Capability  `json:"capabilities"`
	GrantTTL        time.Duration `json:"grant_ttl"`
}

func (l Launch) Clone() Launch { l.Capabilities = slices.Clone(l.Capabilities); return l }

type Grant struct {
	Credential      ticket.Record `json:"credential"`
	LaunchID        string        `json:"launch_id"`
	AuthorityDigest string        `json:"authority_digest"`
	ParentOrigin    string        `json:"parent_origin"`
	FrameID         string        `json:"frame_id"`
	Audience        string        `json:"audience"`
	Capabilities    []Capability  `json:"capabilities"`
}

func (g Grant) Clone() Grant { g.Capabilities = slices.Clone(g.Capabilities); return g }

type Snapshot struct {
	Application Application
	Launch      *Launch
	Grant       *Grant
}

func (s Snapshot) Clone() Snapshot {
	s.Application = s.Application.Clone()
	if s.Launch != nil {
		v := s.Launch.Clone()
		s.Launch = &v
	}
	if s.Grant != nil {
		v := s.Grant.Clone()
		s.Grant = &v
	}
	return s
}

func validCapabilities(caps []Capability, scope ticket.Scope) error {
	if len(caps) == 0 || len(caps) > 64 {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, c := range caps {
		if !ticket.ValidID(c.Permission) || strings.Contains(c.Permission, "*") || c.Resource.Validate() != nil || c.Resource.TenantID != scope.TenantID || c.Resource.AppID != scope.AppID || c.Resource.Attributes != nil {
			return ErrInvalid
		}
		for _, field := range []string{c.Resource.Kind, c.Resource.ID, c.Resource.Scheme, c.Resource.Namespace, c.Resource.ProjectID, c.Resource.Name} {
			if field != "" && (!ticket.ValidID(field) || strings.Contains(field, "*")) {
				return ErrInvalid
			}
		}
		key, err := transition.Fingerprint(c)
		if err != nil || seen[key] {
			return ErrInvalid
		}
		seen[key] = true
	}
	return nil
}
func contains(outer []Capability, inner Capability) bool {
	inner.Resource.Attributes = nil
	for _, c := range outer {
		if reflect.DeepEqual(c, inner) {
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

// ValidOrigin accepts canonical HTTPS origins only (no wildcard, credentials,
// path, query, fragment or trailing slash). Local development should use HTTPS.
func ValidOrigin(origin string) bool {
	u, e := url.Parse(origin)
	if e != nil || !ticket.ValidID(origin) || u.Scheme != "https" || u.Host == "" || u.Host != strings.ToLower(u.Host) || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.String() != origin {
		return false
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" || ip.String() != host {
			return false
		}
		if ip.Is6() {
			host = "[" + host + "]"
		}
	} else {
		if len(host) > 253 || !strings.ContainsAny(host, "abcdefghijklmnopqrstuvwxyz") {
			return false
		}
		for _, label := range strings.Split(host, ".") {
			if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
				return false
			}
			for _, c := range label {
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
					return false
				}
			}
		}
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || n == 443 || strconv.Itoa(n) != port {
			return false
		}
		host += ":" + port
	}
	return u.Host == host
}
func binding(a Application, purpose, frameID string) ticket.Binding {
	return ticket.Binding{Scope: a.Scope, SubjectID: "application:" + a.Scope.ClientID, Purpose: purpose, ResourceID: "frame:" + frameID}
}
func validateLaunch(l Launch, a Application) error {
	h, _ := transition.Fingerprint(a)
	if l.Code.ExpiresAt.After(l.Code.IssuedAt.Add(a.CodeTTL)) || l.Code.ExpiresAt.After(a.ExpiresAt) {
		return ErrDenied
	}
	if l.Code.Validate() != nil || l.Code.Kind != ticket.SingleUse || l.Code.Binding != binding(a, "embed.launch", l.FrameID) || l.AuthorityDigest != h || !ticket.ValidID(l.FrameID) || !slices.Contains(a.ParentOrigins, l.ParentOrigin) || !validChallenge(l.CodeChallenge) || l.GrantTTL <= 0 || l.GrantTTL > a.GrantTTL || validCapabilities(l.Capabilities, a.Scope) != nil || !subset(a.Allowed, l.Capabilities) {
		return ErrDenied
	}
	return nil
}
func validateGrant(g Grant, l Launch, a Application) error {
	if !g.Credential.IssuedAt.Equal(l.Code.ChangedAt) || g.Credential.ExpiresAt.After(a.ExpiresAt) {
		return ErrDenied
	}
	if validateLaunch(l, a) != nil || l.Code.Status != ticket.Consumed || g.Credential.Validate() != nil || g.Credential.Kind != ticket.Access || g.Credential.Binding != binding(a, "embed.access", l.FrameID) || g.LaunchID != l.Code.ID || g.AuthorityDigest != l.AuthorityDigest || g.FrameID != l.FrameID || g.ParentOrigin != l.ParentOrigin || g.Audience != a.Audience || !reflect.DeepEqual(g.Capabilities, l.Capabilities) || g.Credential.ExpiresAt.After(g.Credential.IssuedAt.Add(l.GrantTTL)) {
		return ErrDenied
	}
	return nil
}
