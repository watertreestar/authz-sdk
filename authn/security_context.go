package authn

import (
	"sort"
	"strings"
	"time"
)

// AuthenticationEvidence records one successful authentication proof.
// AuthenticatedAt is intentionally attached to the proof instead of the
// Principal because authentication freshness belongs to a credential event,
// not to the stable identity.
type AuthenticationEvidence struct {
	Method          AuthMethod
	Provider        string
	VerificationID  string
	Assurance       int
	AuthenticatedAt time.Time
}

type CredentialEffectType string

const CredentialEffectRehashRequired CredentialEffectType = "rehash_required"

// CredentialEffect is a persistence-neutral intent returned to the host.
type CredentialEffect struct {
	Type         CredentialEffectType
	CredentialID string
}

// CredentialContext contains the authorization boundaries carried by the
// credential that authenticated a Principal.
//
// ScopeBound and AudienceBound distinguish an unrestricted credential from a
// credential that is restricted to an empty set. An empty bounded set denies
// every permission or audience.
type CredentialContext struct {
	Kind         string
	AppID        string
	ClientID     string
	SessionID    string
	CredentialID string
	TokenID      string
	DelegationID string
	AppGrantID   string
	Issuer       string

	ScopeBound bool
	Scopes     []string

	AudienceBound bool
	Audience      []string

	ExpiresAt time.Time
	Evidence  []AuthenticationEvidence
}

// SessionEffectType identifies a persistence intent produced by pure Session
// evaluation. The host decides whether and how to commit the effect.
type SessionEffectType string

const (
	SessionEffectTouch        SessionEffectType = "touch"
	SessionEffectRevokeExcess SessionEffectType = "revoke_excess"
)

// SessionEffect is data only; the SDK never executes the persistence action.
type SessionEffect struct {
	Type      SessionEffectType
	SessionID string
	At        time.Time
	Count     int
}

// SecurityContext is the complete output of authentication. Principal answers
// who the caller is, while Credential answers within which boundaries the
// caller proved that identity.
type SecurityContext struct {
	Principal         Principal
	Credential        CredentialContext
	CredentialEffects []CredentialEffect
	SessionEffects    []SessionEffect
}

// Clone returns an isolated copy suitable for request contexts.
func (s SecurityContext) Clone() SecurityContext {
	out := s
	out.Principal = s.Principal.Clone()
	out.Credential.Scopes = append([]string(nil), s.Credential.Scopes...)
	out.Credential.Audience = append([]string(nil), s.Credential.Audience...)
	out.Credential.Evidence = append([]AuthenticationEvidence(nil), s.Credential.Evidence...)
	out.CredentialEffects = append([]CredentialEffect(nil), s.CredentialEffects...)
	out.SessionEffects = append([]SessionEffect(nil), s.SessionEffects...)
	return out
}

// EffectiveAssurance returns the strongest assurance represented by the
// authentication evidence and compatibility Principal fields.
func (s SecurityContext) EffectiveAssurance() int {
	assurance := s.Principal.Assurance
	for _, evidence := range s.Credential.Evidence {
		if evidence.Assurance > assurance {
			assurance = evidence.Assurance
		}
	}
	return assurance
}

func contextFromPrincipal(principal Principal, method AuthMethod, assurance int) SecurityContext {
	principal = principal.Clone()
	principal.Methods = appendMethod(principal.Methods, method)
	if assurance > principal.Assurance {
		principal.Assurance = assurance
	}
	context := SecurityContext{Principal: principal}
	if method != "" || assurance > 0 {
		context.Credential.Evidence = []AuthenticationEvidence{{Method: method, Assurance: assurance}}
	}
	return context
}

func normalizeSecurityContext(context SecurityContext, principal Principal, method AuthMethod, assurance int) SecurityContext {
	if context.Principal.Type == "" && context.Principal.ID == "" {
		context.Principal = principal.Clone()
	} else {
		context.Principal = context.Principal.Clone()
	}
	context.Principal.Methods = appendMethod(context.Principal.Methods, method)
	if assurance > context.Principal.Assurance {
		context.Principal.Assurance = assurance
	}
	if len(context.Credential.Evidence) == 0 && (method != "" || assurance > 0) {
		context.Credential.Evidence = []AuthenticationEvidence{{Method: method, Assurance: assurance}}
	}
	context.Credential.Scopes = normalizedStrings(context.Credential.Scopes)
	context.Credential.Audience = normalizedStrings(context.Credential.Audience)
	context.Credential.Evidence = normalizedEvidence(context.Credential.Evidence)
	return context
}

func mergeSecurityContexts(left, right SecurityContext) SecurityContext {
	out := left.Clone()
	out.Principal = left.Principal.Clone()
	for _, method := range right.Principal.Methods {
		out.Principal.Methods = appendMethod(out.Principal.Methods, method)
	}
	if right.Principal.Assurance > out.Principal.Assurance {
		out.Principal.Assurance = right.Principal.Assurance
	}
	out.Credential.ScopeBound, out.Credential.Scopes = intersectBoundedStrings(
		left.Credential.ScopeBound, left.Credential.Scopes,
		right.Credential.ScopeBound, right.Credential.Scopes,
	)
	out.Credential.AudienceBound, out.Credential.Audience = intersectBoundedStrings(
		left.Credential.AudienceBound, left.Credential.Audience,
		right.Credential.AudienceBound, right.Credential.Audience,
	)
	out.Credential.ExpiresAt = earliestTime(left.Credential.ExpiresAt, right.Credential.ExpiresAt)
	out.Credential.Evidence = normalizedEvidence(append(
		append([]AuthenticationEvidence(nil), left.Credential.Evidence...),
		right.Credential.Evidence...,
	))
	out.SessionEffects = append(append([]SessionEffect(nil), left.SessionEffects...), right.SessionEffects...)
	out.CredentialEffects = append(append([]CredentialEffect(nil), left.CredentialEffects...), right.CredentialEffects...)

	// A merged context can contain more than one credential. Preserve an
	// identifier only when both contexts agree; otherwise leave it empty rather
	// than attributing the combined proof to the wrong credential.
	out.Credential.Kind = sameOrEmpty(left.Credential.Kind, right.Credential.Kind)
	out.Credential.AppID = sameOrEmpty(left.Credential.AppID, right.Credential.AppID)
	out.Credential.ClientID = sameOrEmpty(left.Credential.ClientID, right.Credential.ClientID)
	out.Credential.SessionID = sameOrEmpty(left.Credential.SessionID, right.Credential.SessionID)
	out.Credential.CredentialID = sameOrEmpty(left.Credential.CredentialID, right.Credential.CredentialID)
	out.Credential.TokenID = sameOrEmpty(left.Credential.TokenID, right.Credential.TokenID)
	out.Credential.DelegationID = sameOrEmpty(left.Credential.DelegationID, right.Credential.DelegationID)
	out.Credential.AppGrantID = sameOrEmpty(left.Credential.AppGrantID, right.Credential.AppGrantID)
	out.Credential.Issuer = sameOrEmpty(left.Credential.Issuer, right.Credential.Issuer)
	return out
}

func intersectBoundedStrings(leftBound bool, left []string, rightBound bool, right []string) (bool, []string) {
	switch {
	case !leftBound && !rightBound:
		return false, nil
	case leftBound && !rightBound:
		return true, normalizedStrings(left)
	case !leftBound && rightBound:
		return true, normalizedStrings(right)
	}
	rightSet := make(map[string]struct{}, len(right))
	for _, value := range right {
		rightSet[value] = struct{}{}
	}
	intersection := make([]string, 0)
	for _, value := range left {
		if _, ok := rightSet[value]; ok {
			intersection = append(intersection, value)
		}
	}
	return true, normalizedStrings(intersection)
}

func normalizedStrings(values []string) []string {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			set[value] = struct{}{}
		}
	}
	result := make([]string, 0, len(set))
	for value := range set {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func normalizedEvidence(values []AuthenticationEvidence) []AuthenticationEvidence {
	result := make([]AuthenticationEvidence, 0, len(values))
	for _, value := range values {
		if value.Assurance < 0 {
			continue
		}
		duplicate := false
		for _, existing := range result {
			if existing.Method == value.Method && existing.Provider == value.Provider && existing.VerificationID == value.VerificationID && existing.Assurance == value.Assurance && existing.AuthenticatedAt.Equal(value.AuthenticatedAt) {
				duplicate = true
				break
			}
		}
		if !duplicate {
			result = append(result, value)
		}
	}
	return result
}

func earliestTime(left, right time.Time) time.Time {
	if left.IsZero() {
		return right
	}
	if right.IsZero() || left.Before(right) {
		return left
	}
	return right
}

func sameOrEmpty(left, right string) string {
	if left == "" {
		return right
	}
	if right == "" || left == right {
		return left
	}
	return ""
}
