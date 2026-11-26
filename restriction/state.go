// Package restriction implements scoped business bans independently of login
// and role grants. Hosts authorize changes and atomically persist state + audit
// using the returned expected version; the SDK performs no storage I/O.
package restriction

import (
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

var (
	ErrInvalid     = sdkerr.New(sdkerr.CodeRestrictionInvalid, sdkerr.ClassInvalidArgument, "invalid restriction state or request")
	ErrDenied      = sdkerr.New(sdkerr.CodeRestrictionDenied, sdkerr.ClassPermissionDenied, "business operation is restricted")
	ErrUnavailable = sdkerr.New(sdkerr.CodeRestrictionUnavailable, sdkerr.ClassUnavailable, "restriction state unavailable")
)

// Subject is a fully scoped identity. ID retains the accountsystem namespace;
// never replace it with a local/display user ID in provider keys.
type Subject struct {
	Type         authn.PrincipalType
	ID, TenantID string
}

func SubjectOf(p authn.Principal) (Subject, error) {
	s := Subject{Type: p.Type, ID: p.ID, TenantID: p.TenantID}
	return s, s.Validate()
}

func (s Subject) Validate() error {
	if (s.Type != authn.PrincipalUser && s.Type != authn.PrincipalService) || !validID(s.ID) || !validID(s.TenantID) {
		return ErrInvalid
	}
	return nil
}

// Rule is immediate and fixed-duration. Empty AppID explicitly means all apps
// in the subject's tenant; service names are exact, with no wildcard syntax.
// Zero ExpiresAt is permanent. A level L blocks requirements with Level <= L.
type Rule struct {
	AppID, Service       string
	Level                int
	Reason               string
	CreatedAt, ExpiresAt time.Time
}

type State struct {
	Subject Subject
	Version uint64
	Rules   []Rule
}

func (s State) Clone() State {
	s.Rules = append([]Rule(nil), s.Rules...)
	return s
}

// Version zero represents a known absent record, with no rules. Missing data
// due to a provider error must not be converted into this explicit empty state.
func (s State) Validate() error {
	if s.Subject.Validate() != nil || (s.Version == 0 && len(s.Rules) != 0) {
		return ErrInvalid
	}
	seen := map[[2]string]bool{}
	for _, r := range s.Rules {
		key := [2]string{r.AppID, r.Service}
		if !validKey(r.AppID, r.Service) || r.Level <= 0 || !validID(r.Reason) || r.CreatedAt.IsZero() || (!r.ExpiresAt.IsZero() && !r.ExpiresAt.After(r.CreatedAt)) || seen[key] {
			return ErrInvalid
		}
		seen[key] = true
	}
	return nil
}

type DisableRequest struct {
	AppID, Service string
	Level          int
	Duration       time.Duration // zero means permanent, negative is invalid
	Reason         string
	Actor          Subject // attribution only; host must authorize the write
}

type RemoveRequest struct {
	AppID, Service, Reason string
	Actor                  Subject
}

type Transition struct {
	ExpectedVersion uint64
	State           State
	AuditEvents     []audit.Event
}

// Disable replaces the exact app/service rule. Lowering a level or shortening
// a ban is an administrative change too and requires host authorization.
func Disable(s State, r DisableRequest, now time.Time) (Transition, error) {
	if err := validateWrite(s, r.Actor, r.AppID, r.Service, r.Reason, now); err != nil {
		return Transition{}, err
	}
	if r.Level <= 0 || r.Duration < 0 {
		return Transition{}, ErrInvalid
	}
	rule := Rule{AppID: r.AppID, Service: r.Service, Level: r.Level, Reason: r.Reason, CreatedAt: now}
	if r.Duration > 0 {
		rule.ExpiresAt = now.Add(r.Duration)
	}
	next := s.Clone()
	found := false
	for i, old := range next.Rules {
		if old.AppID == r.AppID && old.Service == r.Service {
			next.Rules[i] = rule
			found = true
			break
		}
	}
	if !found {
		next.Rules = append(next.Rules, rule)
	}
	sort.Slice(next.Rules, func(i, j int) bool {
		if next.Rules[i].AppID == next.Rules[j].AppID {
			return next.Rules[i].Service < next.Rules[j].Service
		}
		return next.Rules[i].AppID < next.Rules[j].AppID
	})
	next.Version++
	event := changeEvent(next, r.Actor, r.AppID, r.Service, r.Reason, "restriction.disabled", now)
	event.Details["level"] = strconv.Itoa(r.Level)
	if !rule.ExpiresAt.IsZero() {
		event.Details["expires_at"] = rule.ExpiresAt.UTC().Format(time.RFC3339Nano)
	}
	return Transition{ExpectedVersion: s.Version, State: next, AuditEvents: []audit.Event{event}}, nil
}

// Remove only lifts the exact rule. Removing an app-specific rule cannot lift
// an all-app rule. Keep the versioned empty state to prevent ABA on CAS.
func Remove(s State, r RemoveRequest, now time.Time) (Transition, error) {
	if err := validateWrite(s, r.Actor, r.AppID, r.Service, r.Reason, now); err != nil {
		return Transition{}, err
	}
	next := s.Clone()
	for i, old := range next.Rules {
		if old.AppID == r.AppID && old.Service == r.Service {
			next.Rules = append(next.Rules[:i], next.Rules[i+1:]...)
			next.Version++
			return Transition{ExpectedVersion: s.Version, State: next, AuditEvents: []audit.Event{changeEvent(next, r.Actor, r.AppID, r.Service, r.Reason, "restriction.removed", now)}}, nil
		}
	}
	return Transition{ExpectedVersion: s.Version, State: next}, nil
}

type Result struct {
	Restricted bool
	Version    uint64
	Rule       *Rule // detached copy of the strongest matching rule
}

// Check uses an exclusive expiry boundary. Unrelated businesses/apps remain
// unaffected; both tenant-wide and app rules apply and the stronger one wins.
func Check(s State, appID, service string, level int, now time.Time) (Result, error) {
	if s.Validate() != nil || !validID(appID) || !validID(service) || level <= 0 || now.IsZero() {
		return Result{}, ErrInvalid
	}
	result := Result{Version: s.Version}
	for _, r := range s.Rules {
		if r.CreatedAt.After(now) {
			return Result{}, ErrInvalid
		}
		if r.Service != service || (r.AppID != "" && r.AppID != appID) || r.Level < level || (!r.ExpiresAt.IsZero() && !now.Before(r.ExpiresAt)) {
			continue
		}
		if result.Rule == nil || r.Level > result.Rule.Level || (r.Level == result.Rule.Level && r.AppID < result.Rule.AppID) {
			value := r
			result.Rule = &value
		}
		result.Restricted = true
	}
	return result, nil
}

func validateWrite(s State, actor Subject, app, service, reason string, now time.Time) error {
	if s.Validate() != nil || s.Version == math.MaxUint64 || actor.Validate() != nil || actor.TenantID != s.Subject.TenantID || !validKey(app, service) || !validID(reason) || now.IsZero() {
		return ErrInvalid
	}
	for _, r := range s.Rules {
		if r.CreatedAt.After(now) {
			return ErrInvalid
		}
	}
	return nil
}

func changeEvent(s State, actor Subject, app, service, reason, action string, now time.Time) audit.Event {
	return audit.Event{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryAuthorization, Action: action, Outcome: audit.OutcomeSuccess, TenantID: s.Subject.TenantID, AppID: app, Actor: identity(actor), Subject: identity(s.Subject), Reason: reason, StateVersion: s.Version, At: now, Details: map[string]string{"service": service}}
}
func identity(s Subject) audit.Identity {
	return audit.Identity{Type: string(s.Type), ID: s.ID, TenantID: s.TenantID}
}
func validKey(app, service string) bool { return (app == "" || validID(app)) && validID(service) }
func validID(s string) bool {
	return s != "" && utf8.ValidString(s) && strings.TrimSpace(s) == s && !strings.ContainsFunc(s, unicode.IsControl)
}
