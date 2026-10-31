package authn

import "maps"

// PrincipalType identifies the authenticated entity.
type PrincipalType string

const (
	PrincipalUser    PrincipalType = "user"
	PrincipalService PrincipalType = "service"
)

// AuthMethod identifies how a principal authenticated.
type AuthMethod string

const (
	MethodSession  AuthMethod = "session"
	MethodBearer   AuthMethod = "bearer"
	MethodPassword AuthMethod = "password"
	MethodAPIKey   AuthMethod = "api_key"
	MethodMTLS     AuthMethod = "mtls"
	MethodHMAC     AuthMethod = "hmac"
	MethodOIDC     AuthMethod = "oidc"
	MethodTOTP     AuthMethod = "totp"
	MethodWebAuthn AuthMethod = "webauthn"
	MethodSMS      AuthMethod = "sms"
)

// Principal is the normalized identity produced by authentication.
type Principal struct {
	Type       PrincipalType
	ID         string
	TenantID   string
	Actor      *Principal
	Attributes map[string]any
	Methods    []AuthMethod
	Assurance  int
}

func (p Principal) Clone() Principal {
	out := p
	out.Attributes = maps.Clone(p.Attributes)
	out.Methods = append([]AuthMethod(nil), p.Methods...)
	if p.Actor != nil {
		actor := p.Actor.Clone()
		out.Actor = &actor
	}
	return out
}

// SameIdentity reports whether two principals refer to the same security identity.
func (p Principal) SameIdentity(other Principal) bool {
	return p.Type == other.Type && p.ID == other.ID && p.TenantID == other.TenantID
}
