// Package loginstate defines infrastructure-neutral user-login lifecycle
// contracts. It deliberately imports neither authn nor protocol/issuer packages.
// Host adapters must load authoritative, coherent facts; these types do not
// turn client input into trusted authentication evidence.
package loginstate

import (
	"math"
	"strings"
	"unicode"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

const (
	SchemaVersion      uint32 = 1
	UserSessionProfile        = "user_session_v1"
)

var (
	ErrBindingInvalid           = sdkerr.New(sdkerr.CodeLoginBindingInvalid, sdkerr.ClassUnauthenticated, "invalid login binding")
	ErrStateInvalid             = sdkerr.New(sdkerr.CodeLoginStateInvalid, sdkerr.ClassInvalidArgument, "invalid login state")
	ErrSessionInactive          = sdkerr.New(sdkerr.CodeLoginSessionInactive, sdkerr.ClassUnauthenticated, "login is inactive")
	ErrVersionStale             = sdkerr.New(sdkerr.CodeLoginVersionStale, sdkerr.ClassUnauthenticated, "login authentication version is stale")
	ErrAdmissionDenied          = sdkerr.New(sdkerr.CodeLoginAdmissionDenied, sdkerr.ClassPermissionDenied, "login admission denied")
	ErrCommitConflict           = sdkerr.New(sdkerr.CodeLoginCommitConflict, sdkerr.ClassConflict, "login commit conflict")
	ErrUnavailable              = sdkerr.New(sdkerr.CodeLoginUnavailable, sdkerr.ClassUnavailable, "login state unavailable")
	ErrCommitUnknown            = sdkerr.New(sdkerr.CodeLoginCommitUnknown, sdkerr.ClassUnavailable, "login commit outcome unknown")
	ErrReauthenticationRequired = sdkerr.New(sdkerr.CodeLoginReauthenticationNeeded, sdkerr.ClassUnauthenticated, "login requires reauthentication")
)

// Binding is immutable for the lifetime of a refresh family. SubjectID is an
// internal account identifier, never an OIDC public/pairwise subject projection.
// SessionID identifies the stable login root, not a rotating bearer secret.
type Binding struct {
	SchemaVersion uint32 `json:"schema_version"`
	Issuer        string `json:"issuer"`
	TenantID      string `json:"tenant_id"`
	SubjectType   string `json:"subject_type"`
	SubjectID     string `json:"subject_id"`
	AppID         string `json:"app_id"`
	ClientID      string `json:"client_id"`
	SessionID     string `json:"session_id"`
	FamilyID      string `json:"family_id"`
	AuthVersion   uint64 `json:"auth_version"`
}

func (b Binding) Validate() error {
	if b.SchemaVersion != SchemaVersion || b.SubjectType != "user" || b.AuthVersion == 0 {
		return ErrBindingInvalid
	}
	for _, s := range []string{b.Issuer, b.TenantID, b.SubjectID, b.AppID, b.ClientID, b.SessionID, b.FamilyID} {
		if !validID(s) {
			return ErrBindingInvalid
		}
	}
	return nil
}

// Match rejects missing as well as mismatched fields. It never normalizes or
// mutates either binding, and must not be replaced by partial ID comparisons.
func (b Binding) Match(other Binding) error {
	if b.Validate() != nil || other.Validate() != nil || b != other {
		return ErrBindingInvalid
	}
	return nil
}

// AuthVersionFromLegacy rejects the legacy unset sentinel and negative values.
func AuthVersionFromLegacy(value int64) (uint64, error) {
	if value <= 0 {
		return 0, ErrBindingInvalid
	}
	return uint64(value), nil
}

func AuthVersionToLegacy(value uint64) (int64, error) {
	if value == 0 || value > math.MaxInt64 {
		return 0, ErrBindingInvalid
	}
	return int64(value), nil
}

func NextAuthVersion(value uint64) (uint64, error) {
	if value == 0 || value == math.MaxUint64 {
		return 0, ErrStateInvalid
	}
	return value + 1, nil
}

func validID(value string) bool {
	return value != "" && strings.TrimSpace(value) == value && !strings.ContainsFunc(value, unicode.IsControl)
}
