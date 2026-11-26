package authn

import (
	"github.com/watertreestar/authz-sdk/authn/loginstate"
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
// ScopeUnrestricted and AudienceUnrestricted explicitly opt out of a boundary.
// The zero value is restricted: an empty set denies every permission/audience.
type CredentialContext struct {
	CredentialProfile string
	RefreshFamilyID   string
	Lifecycle         *loginstate.Evaluation
	Kind              string
	AppID             string
	ClientID          string
	SessionID         string
	CredentialID      string
	TokenID           string
	DelegationID      string
	AppGrantID        string
	Issuer            string

	ScopeUnrestricted bool
	Scopes            []string

	AudienceUnrestricted bool
	Audience             []string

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
	if s.Credential.Lifecycle != nil {
		value := *s.Credential.Lifecycle
		out.Credential.Lifecycle = &value
	}
	out.Principal = s.Principal.Clone()
	out.Credential.Scopes = append([]string(nil), s.Credential.Scopes...)
	out.Credential.Audience = append([]string(nil), s.Credential.Audience...)
	out.Credential.Evidence = append([]AuthenticationEvidence(nil), s.Credential.Evidence...)
	out.CredentialEffects = append([]CredentialEffect(nil), s.CredentialEffects...)
	out.SessionEffects = append([]SessionEffect(nil), s.SessionEffects...)
	return out
}

// EffectiveAssurance returns the strongest assurance represented by the
// authentication evidence.
func (s SecurityContext) EffectiveAssurance() int {
	assurance := 0
	for _, evidence := range s.Credential.Evidence {
		if evidence.Assurance > assurance {
			assurance = evidence.Assurance
		}
	}
	return assurance
}

func normalizeSecurityContext(context SecurityContext) SecurityContext {
	context = context.Clone()
	context.Credential.Scopes = normalizedStrings(context.Credential.Scopes)
	context.Credential.Audience = normalizedStrings(context.Credential.Audience)
	context.Credential.Evidence = normalizedEvidence(context.Credential.Evidence)
	return context
}

func mergeSecurityContexts(left, right SecurityContext) SecurityContext {
	out := left.Clone()
	out.Principal = left.Principal.Clone()
	out.Credential.ScopeUnrestricted, out.Credential.Scopes = intersectCredentialSets(
		left.Credential.ScopeUnrestricted, left.Credential.Scopes,
		right.Credential.ScopeUnrestricted, right.Credential.Scopes,
	)
	out.Credential.AudienceUnrestricted, out.Credential.Audience = intersectCredentialSets(
		left.Credential.AudienceUnrestricted, left.Credential.Audience,
		right.Credential.AudienceUnrestricted, right.Credential.Audience,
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
	out.Credential.CredentialProfile = sameOrEmpty(left.Credential.CredentialProfile, right.Credential.CredentialProfile)
	out.Credential.RefreshFamilyID = sameOrEmpty(left.Credential.RefreshFamilyID, right.Credential.RefreshFamilyID)
	// A fence belongs to one exact credential, not an arbitrary merged proof.
	out.Credential.Lifecycle = nil
	out.Credential.CredentialID = sameOrEmpty(left.Credential.CredentialID, right.Credential.CredentialID)
	out.Credential.TokenID = sameOrEmpty(left.Credential.TokenID, right.Credential.TokenID)
	out.Credential.DelegationID = sameOrEmpty(left.Credential.DelegationID, right.Credential.DelegationID)
	out.Credential.AppGrantID = sameOrEmpty(left.Credential.AppGrantID, right.Credential.AppGrantID)
	out.Credential.Issuer = sameOrEmpty(left.Credential.Issuer, right.Credential.Issuer)
	return out
}

func intersectCredentialSets(leftUnrestricted bool, left []string, rightUnrestricted bool, right []string) (bool, []string) {
	switch {
	case leftUnrestricted && rightUnrestricted:
		return true, nil
	case !leftUnrestricted && rightUnrestricted:
		return false, normalizedStrings(left)
	case leftUnrestricted && !rightUnrestricted:
		return false, normalizedStrings(right)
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
	return false, normalizedStrings(intersection)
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
