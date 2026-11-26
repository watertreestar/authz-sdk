package loginflow

import (
	"slices"
	"sort"
	"time"

	"github.com/watertreestar/authz-sdk/authn/loginstate"
)

type AdmissionMode string

const (
	RejectNew   AdmissionMode = "reject_new"
	EvictOldest AdmissionMode = "evict_oldest"
)

// AdmissionRule belongs to a versioned, host-loaded application policy. Empty
// Platforms means every platform in this application, NOT every application.
// Rules are intersected. Platform names are trusted registration metadata.
type AdmissionRule struct {
	ID        string
	Platforms []string
	Limit     int
	Mode      AdmissionMode
}

type AdmissionGroupState struct {
	ID      string
	Version uint64 // zero denotes an absent key; absence is guarded atomically
}

// PlanAdmission returns a deterministic union of victims. Rejected rules are
// checked before any eviction, so an EvictOldest rule cannot turn RejectNew into
// an implicit replacement policy. It has no side effects on any input.
func PlanAdmission(roots []loginstate.SessionRoot, scope loginstate.Scope, appID, platform string, rules []AdmissionRule, now time.Time, idleTTL time.Duration) ([]string, error) {
	if scope.Validate() != nil || !canonicalID(appID) || !canonicalID(platform) || now.IsZero() || idleTTL < 0 || len(rules) == 0 {
		return nil, loginstate.ErrStateInvalid
	}
	ordered := append([]AdmissionRule(nil), rules...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].ID < ordered[j].ID })
	seen := map[string]bool{}
	candidates := []loginstate.SessionRoot{}
	for _, r := range roots {
		if r.Validate() != nil || r.Binding.Scope() != scope {
			return nil, loginstate.ErrStateInvalid
		}
		if seen[r.Binding.SessionID] {
			return nil, loginstate.ErrStateInvalid
		}
		seen[r.Binding.SessionID] = true
		if r.CreatedAt.After(now) || r.LastSeenAt.After(now) {
			return nil, loginstate.ErrStateInvalid
		}
		if r.Binding.AppID == appID && !r.Revoked && now.Before(r.ExpiresAt) && now.Before(r.AbsoluteExpiresAt) && (idleTTL == 0 || now.Before(r.LastSeenAt.Add(idleTTL))) {
			candidates = append(candidates, r)
		}
	}
	seen = map[string]bool{}
	matched := false
	for _, rule := range ordered {
		if !canonicalID(rule.ID) || seen[rule.ID] || rule.Limit <= 0 || (rule.Mode != RejectNew && rule.Mode != EvictOldest) || !uniqueIDs(rule.Platforms) {
			return nil, loginstate.ErrStateInvalid
		}
		seen[rule.ID] = true
		if !matchesPlatform(rule, platform) {
			continue
		}
		matched = true
		if rule.Mode == RejectNew {
			count := 0
			for _, r := range candidates {
				if matchesPlatform(rule, r.PlatformClass) {
					count++
				}
			}
			if count >= rule.Limit {
				return nil, loginstate.ErrAdmissionDenied
			}
		}
	}
	if !matched {
		return nil, loginstate.ErrStateInvalid
	}
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if !a.LastSeenAt.Equal(b.LastSeenAt) {
			return a.LastSeenAt.Before(b.LastSeenAt)
		}
		if !a.CreatedAt.Equal(b.CreatedAt) {
			return a.CreatedAt.Before(b.CreatedAt)
		}
		return a.Binding.SessionID < b.Binding.SessionID
	})
	victims := map[string]bool{}
	for _, rule := range ordered {
		if !matchesPlatform(rule, platform) {
			continue
		}
		count := 0
		for _, r := range candidates {
			if !victims[r.Binding.SessionID] && matchesPlatform(rule, r.PlatformClass) {
				count++
			}
		}
		for _, r := range candidates {
			if count < rule.Limit {
				break
			}
			if !victims[r.Binding.SessionID] && matchesPlatform(rule, r.PlatformClass) {
				victims[r.Binding.SessionID] = true
				count--
			}
		}
	}
	result := make([]string, 0, len(victims))
	for id := range victims {
		result = append(result, id)
	}
	sort.Strings(result)
	return result, nil
}

func matchesPlatform(rule AdmissionRule, platform string) bool {
	return len(rule.Platforms) == 0 || slices.Contains(rule.Platforms, platform)
}
