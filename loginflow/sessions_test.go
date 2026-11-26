package loginflow

import (
	"errors"
	"math"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/authn/loginstate"
)

// Tests use one coherent host snapshot. Production catalogs join each client's
// current policy instead of copying the active client's policy to all entries.
func catalogForTest(s LoginSnapshot) SessionCatalog {
	c := SessionCatalog{Scope: s.Scope, Version: s.Sessions.Version + 1}
	for _, sr := range s.SessionRoots {
		for _, fr := range s.FamilyRoots {
			if sr.Binding == fr.Binding {
				sec := s.Security
				sec.AppID = sr.Binding.AppID
				sec.ClientID = sr.Binding.ClientID
				c.Entries = append(c.Entries, SessionEntry{Session: sr, Family: fr, Security: sec, Policy: loginstate.Policy{SessionAbsoluteTTL: s.Policy.Lifetime.SessionAbsoluteTTL, SessionIdleTTL: s.Policy.Lifetime.SessionIdleTTL}, Device: DeviceInfo{Name: "test device", LastIP: "192.0.2.1"}})
			}
		}
	}
	return c
}

func TestSessionCatalogPerClientStateAndPagination(t *testing.T) {
	h, _, _, _, start := loggedIn(t)
	c := catalogForTest(h.load("proof"))
	second := c.Entries[0]
	second.Session.Binding.SessionID, second.Session.Binding.FamilyID, second.Session.Binding.ClientID = "session-2", "family-2", "web"
	second.Family.Binding = second.Session.Binding
	second.Security.ClientID = "web"
	second.Security.ClientEnabled = false
	second.Session.LastSeenAt = start.Add(time.Minute)
	second.Session.RememberMe = true
	c.Entries = append(c.Entries, second)
	q := SessionQuery{AppID: "bank", Limit: 1, CurrentSessionID: "session-1"}
	page, err := QuerySessions(c, q, start.Add(2*time.Minute))
	if err != nil || page.Total != 2 || page.NextOffset != 1 || len(page.Items) != 1 || page.Items[0].Status != SessionDisabled || !page.Items[0].RememberMe || page.Items[0].Current {
		t.Fatal(page, err)
	}
	q.Offset, q.Version = page.NextOffset, page.Version
	page, err = QuerySessions(c, q, start.Add(2*time.Minute))
	if err != nil || len(page.Items) != 1 || !page.Items[0].Current || page.NextOffset != -1 {
		t.Fatal(page, err)
	}
	q.Offset = math.MaxInt
	if p, err := QuerySessions(c, q, start.Add(2*time.Minute)); err != nil || len(p.Items) != 0 {
		t.Fatal(p, err)
	}
	q.Offset, q.ActiveOnly = 0, true
	if p, err := QuerySessions(c, q, start.Add(2*time.Minute)); err != nil || p.Total != 1 {
		t.Fatal(p, err)
	}
	c.Version++
	if _, err := QuerySessions(c, q, start.Add(2*time.Minute)); !errors.Is(err, loginstate.ErrCommitConflict) {
		t.Fatal(err)
	}
}

func TestSessionCatalogValidatesFilteredRecords(t *testing.T) {
	h, _, _, _, now := loggedIn(t)
	for _, mutate := range []func(*SessionCatalog){
		func(c *SessionCatalog) { c.Entries[0].Session.Binding.SubjectID = "foreign" },
		func(c *SessionCatalog) { c.Entries = append(c.Entries, c.Entries[0]) },
		func(c *SessionCatalog) { c.Entries[0].Device.LastIP = "untrusted header" },
		func(c *SessionCatalog) { c.Entries[0].Session.LastSeenAt = now.Add(time.Second) },
		func(c *SessionCatalog) { c.Entries[0].Policy.SessionIdleTTL = -1 },
		func(c *SessionCatalog) { c.Entries[0].Security.ClientID = "other" },
	} {
		c := catalogForTest(h.load("proof"))
		mutate(&c)
		if _, err := QuerySessions(c, SessionQuery{AppID: "filtered-out"}, now); err == nil {
			t.Fatal("invalid hidden record accepted")
		}
	}
	c := catalogForTest(h.load("proof"))
	if _, err := QuerySessions(c, SessionQuery{CurrentSessionID: "missing"}, now); err == nil {
		t.Fatal("invented current device")
	}
	if page, err := QuerySessions(SessionCatalog{Scope: c.Scope, Version: 1}, SessionQuery{}, now); err != nil || page.Total != 0 {
		t.Fatal(page, err)
	}
}

func TestSessionCatalogStatusAndExactDeadlines(t *testing.T) {
	h, _, _, _, now := loggedIn(t)
	base := catalogForTest(h.load("proof")).Entries[0]
	for _, tc := range []struct {
		name string
		edit func(*SessionEntry)
		at   time.Time
		want SessionStatus
	}{
		{"active", func(*SessionEntry) {}, now, SessionActive},
		{"idle boundary", func(*SessionEntry) {}, now.Add(15 * time.Minute), SessionExpired},
		{"family revoked", func(e *SessionEntry) { e.Family.Revoked = true }, now, SessionRevoked},
		{"version", func(e *SessionEntry) { e.Security.AuthVersion++ }, now, SessionStale},
		{"disabled", func(e *SessionEntry) { e.Security.AccountEnabled = false }, now, SessionDisabled},
		{"current policy cap", func(e *SessionEntry) { e.Policy.SessionAbsoluteTTL = time.Minute }, now.Add(time.Minute), SessionExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := base
			tc.edit(&e)
			got, err := projectSession(h.state.Scope, e, tc.at)
			if err != nil || got.Status != tc.want {
				t.Fatal(got, err)
			}
		})
	}
}
