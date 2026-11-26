package loginflow

import (
	"context"
	"net/netip"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

// DeviceInfo is optional host-recorded display metadata, never identity proof.
// The SDK does not collect IP addresses, user agents or device fingerprints.
type DeviceInfo struct {
	ID, Name, UserAgent, LastIP string
}

// SessionEntry contains current policy for THIS session's app/client. Reusing
// one client's enablement or idle policy for every device is not valid.
type SessionEntry struct {
	Session  loginstate.SessionRoot
	Family   loginstate.FamilyRoot
	Security loginstate.SecurityState
	Policy   loginstate.Policy
	Device   DeviceInfo
}

// SessionCatalog is a complete, coherent read of one subject across apps.
// Version is a host read revision covering entries AND their current policies;
// even an empty catalog has an explicit scope and a positive revision.
type SessionCatalog struct {
	Scope   loginstate.Scope
	Version uint64
	Entries []SessionEntry
}

type SessionCatalogProvider interface {
	LoadSessionCatalog(context.Context, loginstate.Scope) (SessionCatalog, error)
}
type SessionCatalogProviderFunc func(context.Context, loginstate.Scope) (SessionCatalog, error)

func (f SessionCatalogProviderFunc) LoadSessionCatalog(ctx context.Context, scope loginstate.Scope) (SessionCatalog, error) {
	return f(ctx, scope)
}

type SessionStatus string

const (
	SessionActive   SessionStatus = "active"
	SessionRevoked  SessionStatus = "revoked"
	SessionExpired  SessionStatus = "expired"
	SessionStale    SessionStatus = "stale"
	SessionDisabled SessionStatus = "disabled"
)

// TerminalSession is a secret-free view. Active means the login chain is usable
// at CheckedAt, not that a socket is connected or a person is online.
type TerminalSession struct {
	SessionID, AppID, ClientID, PlatformClass string
	Device                                    DeviceInfo
	Status                                    SessionStatus
	Current, RememberMe                       bool
	CreatedAt, LastSeenAt, AuthenticatedAt    time.Time
	ExpiresAt                                 time.Time // earliest current absolute, idle or family deadline
}

type SessionQuery struct {
	AppID, PlatformClass, CurrentSessionID string
	ActiveOnly                             bool
	Offset, Limit                          int    // default limit 50, maximum 200
	Version                                uint64 // set on later pages; changed revisions fail
}

type SessionPage struct {
	Version    uint64
	CheckedAt  time.Time
	Items      []TerminalSession
	Total      int
	NextOffset int // -1 when there is no next page
}

// QuerySessions validates the whole catalog before applying filters. Foreign,
// duplicate or malformed entries never disappear silently behind a filter.
// Ordering is LastSeenAt descending, then SessionID ascending. This pure query
// does not authorize the caller; use Service or host authorization for HTTP.
func QuerySessions(c SessionCatalog, q SessionQuery, now time.Time) (SessionPage, error) {
	if c.Scope.Validate() != nil || c.Version == 0 || now.IsZero() || q.Offset < 0 || q.Limit < 0 || q.Limit > 200 || (q.AppID != "" && !canonicalID(q.AppID)) || (q.PlatformClass != "" && !canonicalID(q.PlatformClass)) || (q.CurrentSessionID != "" && !canonicalID(q.CurrentSessionID)) {
		return SessionPage{}, sdkerr.ErrInvalidArgument
	}
	if q.Version != 0 && q.Version != c.Version {
		return SessionPage{}, loginstate.ErrCommitConflict
	}
	seenSessions, seenFamilies := map[string]bool{}, map[string]bool{}
	clients := map[[2]string]SessionEntry{}
	apps := map[string]bool{}
	items := make([]TerminalSession, 0, len(c.Entries))
	currentFound := q.CurrentSessionID == ""
	for i, entry := range c.Entries {
		view, err := projectSession(c.Scope, entry, now)
		if err != nil {
			return SessionPage{}, err
		}
		b, sec := entry.Session.Binding, entry.Security
		if seenSessions[b.SessionID] || seenFamilies[b.FamilyID] {
			return SessionPage{}, loginstate.ErrStateInvalid
		}
		seenSessions[b.SessionID], seenFamilies[b.FamilyID] = true, true
		if i > 0 {
			first := c.Entries[0].Security
			if sec.AccountVersion != first.AccountVersion || sec.AuthVersion != first.AuthVersion || sec.AccountEnabled != first.AccountEnabled {
				return SessionPage{}, loginstate.ErrStateInvalid
			}
		}
		key := [2]string{b.AppID, b.ClientID}
		if old, ok := clients[key]; ok && (old.Security != sec || old.Policy != entry.Policy) {
			return SessionPage{}, loginstate.ErrStateInvalid
		}
		if enabled, ok := apps[b.AppID]; ok && enabled != sec.AppEnabled {
			return SessionPage{}, loginstate.ErrStateInvalid
		}
		clients[key], apps[b.AppID] = entry, sec.AppEnabled
		view.Current = b.SessionID == q.CurrentSessionID
		currentFound = currentFound || view.Current
		if (q.AppID != "" && b.AppID != q.AppID) || (q.PlatformClass != "" && view.PlatformClass != q.PlatformClass) || (q.ActiveOnly && view.Status != SessionActive) {
			continue
		}
		items = append(items, view)
	}
	if !currentFound {
		return SessionPage{}, loginstate.ErrBindingInvalid
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].LastSeenAt.Equal(items[j].LastSeenAt) {
			return items[i].SessionID < items[j].SessionID
		}
		return items[i].LastSeenAt.After(items[j].LastSeenAt)
	})
	if q.Limit == 0 {
		q.Limit = 50
	}
	start := min(q.Offset, len(items))
	end := start + min(q.Limit, len(items)-start)
	next := -1
	if end < len(items) {
		next = end
	}
	return SessionPage{Version: c.Version, CheckedAt: now, Items: items[start:end], Total: len(items), NextOffset: next}, nil
}

func projectSession(scope loginstate.Scope, entry SessionEntry, now time.Time) (TerminalSession, error) {
	s, f, sec, p := entry.Session, entry.Family, entry.Security, entry.Policy
	b := s.Binding
	if scope.Validate() != nil || now.IsZero() || s.MatchFamily(f) != nil || b.Scope() != scope || sec.Scope != scope || sec.AppID != b.AppID || sec.ClientID != b.ClientID || sec.AccountVersion == 0 || sec.AuthVersion == 0 || sec.ClientPolicyVersion == 0 || p.SessionAbsoluteTTL < 0 || p.SessionIdleTTL < 0 || s.CreatedAt.After(now) || s.LastSeenAt.After(now) || f.CreatedAt.After(now) || !validDevice(entry.Device) {
		return TerminalSession{}, loginstate.ErrStateInvalid
	}
	deadline := s.ExpiresAt
	for _, candidate := range []time.Time{s.AbsoluteExpiresAt, f.ExpiresAt} {
		if candidate.Before(deadline) {
			deadline = candidate
		}
	}
	if p.SessionAbsoluteTTL > 0 && s.CreatedAt.Add(p.SessionAbsoluteTTL).Before(deadline) {
		deadline = s.CreatedAt.Add(p.SessionAbsoluteTTL)
	}
	if p.SessionIdleTTL > 0 && s.LastSeenAt.Add(p.SessionIdleTTL).Before(deadline) {
		deadline = s.LastSeenAt.Add(p.SessionIdleTTL)
	}
	status := SessionActive
	switch {
	case s.Revoked || f.Revoked:
		status = SessionRevoked
	case sec.AuthVersion != b.AuthVersion:
		status = SessionStale
	case !sec.AccountEnabled || !sec.ClientEnabled || !sec.AppEnabled || !sec.UserSessionAllowed:
		status = SessionDisabled
	case !now.Before(deadline):
		status = SessionExpired
	}
	return TerminalSession{SessionID: b.SessionID, AppID: b.AppID, ClientID: b.ClientID, PlatformClass: s.PlatformClass, Device: entry.Device, Status: status, RememberMe: s.RememberMe, CreatedAt: s.CreatedAt, LastSeenAt: s.LastSeenAt, AuthenticatedAt: s.AuthenticatedAt, ExpiresAt: deadline}, nil
}

func validDevice(d DeviceInfo) bool {
	for _, field := range []struct {
		value string
		max   int
	}{{d.ID, 256}, {d.Name, 256}, {d.UserAgent, 2048}, {d.LastIP, 64}} {
		if len(field.value) > field.max || !utf8.ValidString(field.value) || strings.ContainsFunc(field.value, unicode.IsControl) {
			return false
		}
	}
	if d.LastIP != "" {
		addr, err := netip.ParseAddr(d.LastIP)
		if err != nil || addr.Zone() != "" {
			return false
		}
	}
	return true
}
