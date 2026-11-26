// Package accountsystem isolates human account systems such as members and
// administrators while reusing the SDK's existing identity and login models.
package accountsystem

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

const subjectPrefix = "acct:v1:"

var (
	ErrMismatch = sdkerr.New(sdkerr.CodeAuthAccountSystemMismatch, sdkerr.ClassUnauthenticated, "account system mismatch")
	ErrNotFound = sdkerr.New(sdkerr.CodeAccountSystemNotFound, sdkerr.ClassNotFound, "account system not registered")
)

// SubjectID returns the canonical internal account ID for a system-local ID.
// Use it BEFORE creating accounts, credentials, role assignments or tokens.
// It encodes identity, not authentication or authorization. Never retag an
// already authenticated principal to make it belong to another system.
func SubjectID(system, localID string) (string, error) {
	if !validName(system) || !validID(localID) {
		return "", sdkerr.ErrInvalidArgument
	}
	value, err := json.Marshal([2]string{system, localID})
	if err != nil {
		return "", err
	}
	return subjectPrefix + base64.RawURLEncoding.EncodeToString(value), nil
}

// ParseSubjectID decodes only canonical version-1 IDs. Decoding an ID does not
// verify a credential; use System.Authenticate for authentication.
func ParseSubjectID(subjectID string) (system, localID string, err error) {
	if !strings.HasPrefix(subjectID, subjectPrefix) {
		return "", "", ErrMismatch
	}
	value, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(subjectID, subjectPrefix))
	if err != nil {
		return "", "", ErrMismatch
	}
	var parts []string
	if json.Unmarshal(value, &parts) != nil || len(parts) != 2 {
		return "", "", ErrMismatch
	}
	canonical, err := SubjectID(parts[0], parts[1])
	if err != nil || canonical != subjectID {
		return "", "", ErrMismatch
	}
	return parts[0], parts[1], nil
}

func validName(name string) bool {
	if len(name) == 0 || len(name) > 64 || name[0] < 'a' || name[0] > 'z' {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func validID(value string) bool {
	return value != "" && utf8.ValidString(value) && strings.TrimSpace(value) == value && !strings.ContainsFunc(value, unicode.IsControl)
}

func checkPrincipal(system string, principal authn.Principal) error {
	tenantID := principal.TenantID
	seen := map[*authn.Principal]bool{}
	for current := &principal; current != nil; current = current.Actor {
		if seen[current] || current.Type != authn.PrincipalUser || !validID(current.TenantID) || current.TenantID != tenantID {
			return ErrMismatch
		}
		seen[current] = true
		name, _, err := ParseSubjectID(current.ID)
		if err != nil || name != system {
			return ErrMismatch
		}
	}
	return nil
}

// SubjectID returns a stable ID within this account system.
func (s *System) SubjectID(localID string) (string, error) {
	if s == nil {
		return "", sdkerr.ErrInvalidConfiguration
	}
	return SubjectID(s.name, localID)
}

// Principal constructs identity metadata for provisioning, not proof of login.
func (s *System) Principal(tenantID, localID string) (authn.Principal, error) {
	if !validID(tenantID) {
		return authn.Principal{}, sdkerr.ErrInvalidArgument
	}
	id, err := s.SubjectID(localID)
	if err != nil {
		return authn.Principal{}, err
	}
	return authn.Principal{Type: authn.PrincipalUser, ID: id, TenantID: tenantID}, nil
}

// Scope addresses the existing loginflow repository/transaction namespace.
// Issuer and tenant must come from trusted host configuration. The host keeps
// the full scope, including the encoded SubjectID, in every persistence key.
func (s *System) Scope(issuer, tenantID, localID string) (loginstate.Scope, error) {
	id, err := s.SubjectID(localID)
	if err != nil {
		return loginstate.Scope{}, err
	}
	scope := loginstate.Scope{Issuer: issuer, TenantID: tenantID, SubjectID: id}
	if err := scope.Validate(); err != nil {
		return loginstate.Scope{}, err
	}
	return scope, nil
}

// LocalID reads a previously authenticated principal without discarding the
// system boundary. Keep Principal.ID for all authorization and persistence.
func (s *System) LocalID(principal authn.Principal) (string, error) {
	if s == nil || s.manager == nil {
		return "", sdkerr.ErrInvalidConfiguration
	}
	if err := checkPrincipal(s.name, principal); err != nil {
		return "", err
	}
	_, localID, err := ParseSubjectID(principal.ID)
	return localID, err
}
