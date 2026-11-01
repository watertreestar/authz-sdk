package loginstate

import (
	"context"
	"slices"
	"time"
)

// Access describes already cryptographically verified claims, or a finalized
// issuer candidate. It is not a substitute for signature verification.
type Access struct {
	Profile                        string
	Binding                        Binding
	TokenID                        string
	IssuedAt, NotBefore, ExpiresAt time.Time
	Scopes, Audience               []string
	AuthenticatedAt                time.Time
	Methods                        []string
	Assurance                      int
}

func (a Access) Clone() Access {
	a.Scopes = slices.Clone(a.Scopes)
	a.Audience = slices.Clone(a.Audience)
	a.Methods = slices.Clone(a.Methods)
	return a
}

func (a Access) Validate() error {
	if a.Profile != UserSessionProfile || a.Binding.Validate() != nil || !validID(a.TokenID) || a.IssuedAt.IsZero() || a.NotBefore.Before(a.IssuedAt) || !a.ExpiresAt.After(a.NotBefore) || a.AuthenticatedAt.IsZero() || a.AuthenticatedAt.After(a.IssuedAt) || a.Assurance <= 0 || len(a.Methods) == 0 || len(a.Audience) == 0 || !validSet(a.Scopes) || !validSet(a.Audience) || !validSet(a.Methods) {
		return ErrBindingInvalid
	}
	return nil
}

// TokenRecord is the strict projection of an authoritative tracked access
// token. Refresh records cannot be projected as an access token by a resolver.
type TokenRecord struct {
	Access  Access
	Kind    string
	Version uint64
	Revoked bool
}

// SecurityState describes authoritative current enablement and versions scoped
// to the requested Binding. A resolver must not supply another account's facts.
type SecurityState struct {
	Scope                                                         Scope
	AppID, ClientID                                               string
	AccountEnabled, ClientEnabled, AppEnabled, UserSessionAllowed bool
	AuthVersion                                                   uint64
	AccountVersion, ClientPolicyVersion                           uint64
}

type Policy struct {
	SessionAbsoluteTTL time.Duration
	SessionIdleTTL     time.Duration
}

// Snapshot must be resolved from one coherent, authoritative read point. Plain
// independently cached records or asynchronous replicas violate this contract.
type Snapshot struct {
	Token    TokenRecord
	Session  SessionRoot
	Family   FamilyRoot
	Security SecurityState
	Policy   Policy
}

// Resolver must use fully scoped keys, return only coherent authoritative facts,
// and distinguish invalid/missing credentials from infrastructure errors. Host
// failures must wrap ErrUnavailable; there is no offline fallback.
type Resolver interface {
	ResolveLifecycle(context.Context, Access) (Snapshot, error)
}
type ResolverFunc func(context.Context, Access) (Snapshot, error)

func (f ResolverFunc) ResolveLifecycle(ctx context.Context, a Access) (Snapshot, error) {
	return f(ctx, a)
}

// Evaluation can be used as a business commit fence, never as authorization to
// bypass a second current-state check. It does not update activity or evidence.
type Evaluation struct {
	Binding                                                                          Binding
	CheckedAt                                                                        time.Time
	SessionDeadline, IdleDeadline, FamilyDeadline                                    time.Time
	AccountVersion, ClientPolicyVersion, SessionVersion, FamilyVersion, TokenVersion uint64
}

// EvaluateLifecycle never performs I/O, never expands token scopes, never
// touches activity and never mutates its inputs. Every deadline is exclusive.
func EvaluateLifecycle(a Access, s Snapshot, now time.Time) (Evaluation, error) {
	if now.IsZero() || a.Validate() != nil {
		return Evaluation{}, ErrBindingInvalid
	}
	if s.Token.Kind != "access_token" || s.Token.Version == 0 || s.Token.Access.Validate() != nil || !sameAccess(a, s.Token.Access) {
		return Evaluation{}, ErrBindingInvalid
	}
	if err := s.Session.MatchFamily(s.Family); err != nil {
		return Evaluation{}, err
	}
	if err := a.Binding.Match(s.Session.Binding); err != nil {
		return Evaluation{}, err
	}
	sec := s.Security
	if sec.Scope != a.Binding.Scope() || sec.AppID != a.Binding.AppID || sec.ClientID != a.Binding.ClientID || sec.AccountVersion == 0 || sec.ClientPolicyVersion == 0 {
		return Evaluation{}, ErrBindingInvalid
	}
	if sec.AuthVersion != a.Binding.AuthVersion {
		return Evaluation{}, ErrVersionStale
	}
	if !sec.AccountEnabled || !sec.ClientEnabled || !sec.AppEnabled || !sec.UserSessionAllowed || s.Token.Revoked || s.Session.Revoked || s.Family.Revoked {
		return Evaluation{}, ErrSessionInactive
	}
	if s.Policy.SessionIdleTTL < 0 || s.Policy.SessionAbsoluteTTL < 0 {
		return Evaluation{}, ErrStateInvalid
	}
	deadline := s.Session.ExpiresAt
	if s.Session.AbsoluteExpiresAt.Before(deadline) {
		deadline = s.Session.AbsoluteExpiresAt
	}
	if s.Policy.SessionAbsoluteTTL > 0 {
		candidate := s.Session.CreatedAt.Add(s.Policy.SessionAbsoluteTTL)
		if candidate.Before(deadline) {
			deadline = candidate
		}
	}
	idle := time.Time{}
	if s.Policy.SessionIdleTTL > 0 {
		idle = s.Session.LastSeenAt.Add(s.Policy.SessionIdleTTL)
	}
	if a.IssuedAt.After(now) || a.NotBefore.After(now) || s.Session.CreatedAt.After(now) || s.Session.LastSeenAt.After(now) || s.Family.CreatedAt.After(now) || !now.Before(a.ExpiresAt) || !now.Before(deadline) || !now.Before(s.Family.ExpiresAt) || (!idle.IsZero() && !now.Before(idle)) {
		return Evaluation{}, ErrSessionInactive
	}
	if a.ExpiresAt.After(s.Session.ExpiresAt) || a.ExpiresAt.After(s.Family.ExpiresAt) || a.IssuedAt.Before(s.Family.CreatedAt) {
		return Evaluation{}, ErrBindingInvalid
	}
	return Evaluation{Binding: a.Binding, CheckedAt: now, SessionDeadline: deadline, IdleDeadline: idle, FamilyDeadline: s.Family.ExpiresAt, AccountVersion: sec.AccountVersion, ClientPolicyVersion: sec.ClientPolicyVersion, SessionVersion: s.Session.Version, FamilyVersion: s.Family.Version, TokenVersion: s.Token.Version}, nil
}

// Match requires exact binding, times, authentication evidence and set equality.
// It validates both inputs and never changes either credential's boundaries.
func (a Access) Match(b Access) error {
	if a.Validate() != nil || b.Validate() != nil || !sameAccess(a, b) {
		return ErrBindingInvalid
	}
	return nil
}

func sameAccess(a, b Access) bool {
	return a.Profile == b.Profile && a.Binding == b.Binding && a.TokenID == b.TokenID && a.IssuedAt.Equal(b.IssuedAt) && a.NotBefore.Equal(b.NotBefore) && a.ExpiresAt.Equal(b.ExpiresAt) && a.AuthenticatedAt.Equal(b.AuthenticatedAt) && a.Assurance == b.Assurance && sameSet(a.Scopes, b.Scopes) && sameSet(a.Audience, b.Audience) && sameSet(a.Methods, b.Methods)
}
func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, v := range a {
		if !slices.Contains(b, v) {
			return false
		}
	}
	return true
}
func validSet(values []string) bool {
	seen := map[string]bool{}
	for _, v := range values {
		if !validID(v) || seen[v] {
			return false
		}
		seen[v] = true
	}
	return true
}
