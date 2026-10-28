// Package oauthflow implements transport-neutral OAuth authorization-code,
// PKCE, client and consent state machines. It exposes no HTTP endpoint and
// never stores client secrets, authorization-code plaintext or tokens.
package oauthflow

import "time"

type ClientType string
type ClientStatus string
type GrantType string
type ClientAuthenticationMethod string
type PKCEPolicy string
type ConsentStatus string
type AuthorizationCodeStatus string

const (
	ClientPublic       ClientType = "public"
	ClientConfidential ClientType = "confidential"

	ClientRegistered ClientStatus = "registered"
	ClientActive     ClientStatus = "active"
	ClientSuspended  ClientStatus = "suspended"
	ClientRevoked    ClientStatus = "revoked"

	GrantAuthorizationCode GrantType = "authorization_code"
	GrantClientCredentials GrantType = "client_credentials"

	AuthMethodNone              ClientAuthenticationMethod = "none"
	AuthMethodClientSecretBasic ClientAuthenticationMethod = "client_secret_basic"
	AuthMethodPrivateKeyJWT     ClientAuthenticationMethod = "private_key_jwt"
	AuthMethodMTLS              ClientAuthenticationMethod = "mtls"

	PKCERequired PKCEPolicy = "required"
	PKCEOptional PKCEPolicy = "optional"

	ConsentRequested ConsentStatus = "requested"
	ConsentApproved  ConsentStatus = "approved"
	ConsentDenied    ConsentStatus = "denied"
	ConsentRevoked   ConsentStatus = "revoked"
	ConsentExpired   ConsentStatus = "expired"

	CodeIssued   AuthorizationCodeStatus = "issued"
	CodeConsumed AuthorizationCodeStatus = "consumed"
	CodeRevoked  AuthorizationCodeStatus = "revoked"
	CodeExpired  AuthorizationCodeStatus = "expired"

	PKCEMethodS256 = "S256"
)

type ClientDefinition struct {
	ID                    string                       `json:"id"`
	TenantID              string                       `json:"tenant_id"`
	AppID                 string                       `json:"app_id,omitempty"`
	Name                  string                       `json:"name"`
	Type                  ClientType                   `json:"type"`
	Status                ClientStatus                 `json:"status"`
	RedirectURIs          []string                     `json:"redirect_uris,omitempty"`
	GrantTypes            []GrantType                  `json:"grant_types"`
	AuthenticationMethods []ClientAuthenticationMethod `json:"authentication_methods"`
	AllowedScopes         []string                     `json:"allowed_scopes"`
	AllowedAudiences      []string                     `json:"allowed_audiences"`
	PKCEPolicy            PKCEPolicy                   `json:"pkce_policy"`
	Version               uint64                       `json:"version"`
	CreatedAt             time.Time                    `json:"created_at"`
	UpdatedAt             time.Time                    `json:"updated_at"`
}

type AuthorizationRequest struct {
	TenantID            string   `json:"tenant_id"`
	ClientID            string   `json:"client_id"`
	RedirectURI         string   `json:"redirect_uri"`
	ResponseType        string   `json:"response_type"`
	Scopes              []string `json:"scopes"`
	Audiences           []string `json:"audiences,omitempty"`
	State               string   `json:"state"`
	Nonce               string   `json:"nonce,omitempty"`
	CodeChallenge       string   `json:"code_challenge,omitempty"`
	CodeChallengeMethod string   `json:"code_challenge_method,omitempty"`
}

type Consent struct {
	ID                 string        `json:"id"`
	TenantID           string        `json:"tenant_id"`
	ClientID           string        `json:"client_id"`
	SubjectID          string        `json:"subject_id"`
	RequestedScopes    []string      `json:"requested_scopes"`
	RequestedAudiences []string      `json:"requested_audiences,omitempty"`
	GrantedScopes      []string      `json:"granted_scopes,omitempty"`
	GrantedAudiences   []string      `json:"granted_audiences,omitempty"`
	Status             ConsentStatus `json:"status"`
	ExpiresAt          time.Time     `json:"expires_at"`
	CreatedAt          time.Time     `json:"created_at"`
	UpdatedAt          time.Time     `json:"updated_at"`
	Version            uint64        `json:"version"`
}

type AuthorizationCode struct {
	ID                  string                  `json:"id"`
	TenantID            string                  `json:"tenant_id"`
	ClientID            string                  `json:"client_id"`
	SubjectID           string                  `json:"subject_id"`
	ConsentID           string                  `json:"consent_id"`
	RedirectURI         string                  `json:"redirect_uri"`
	Scopes              []string                `json:"scopes"`
	Audiences           []string                `json:"audiences,omitempty"`
	CodeDigest          string                  `json:"code_digest"`
	CodeChallenge       string                  `json:"code_challenge,omitempty"`
	CodeChallengeMethod string                  `json:"code_challenge_method,omitempty"`
	Nonce               string                  `json:"nonce,omitempty"`
	Status              AuthorizationCodeStatus `json:"status"`
	ExpiresAt           time.Time               `json:"expires_at"`
	CreatedAt           time.Time               `json:"created_at"`
	UpdatedAt           time.Time               `json:"updated_at"`
	Version             uint64                  `json:"version"`
}

type State struct {
	Version  uint64              `json:"version"`
	Clients  []ClientDefinition  `json:"clients,omitempty"`
	Consents []Consent           `json:"consents,omitempty"`
	Codes    []AuthorizationCode `json:"authorization_codes,omitempty"`
}

func (s State) Clone() State {
	out := s
	out.Clients = make([]ClientDefinition, len(s.Clients))
	for i, client := range s.Clients {
		client.RedirectURIs = append([]string(nil), client.RedirectURIs...)
		client.GrantTypes = append([]GrantType(nil), client.GrantTypes...)
		client.AuthenticationMethods = append([]ClientAuthenticationMethod(nil), client.AuthenticationMethods...)
		client.AllowedScopes = append([]string(nil), client.AllowedScopes...)
		client.AllowedAudiences = append([]string(nil), client.AllowedAudiences...)
		out.Clients[i] = client
	}
	out.Consents = make([]Consent, len(s.Consents))
	for i, consent := range s.Consents {
		consent.RequestedScopes = append([]string(nil), consent.RequestedScopes...)
		consent.RequestedAudiences = append([]string(nil), consent.RequestedAudiences...)
		consent.GrantedScopes = append([]string(nil), consent.GrantedScopes...)
		consent.GrantedAudiences = append([]string(nil), consent.GrantedAudiences...)
		out.Consents[i] = consent
	}
	out.Codes = make([]AuthorizationCode, len(s.Codes))
	for i, code := range s.Codes {
		code.Scopes = append([]string(nil), code.Scopes...)
		code.Audiences = append([]string(nil), code.Audiences...)
		out.Codes[i] = code
	}
	return out
}

type CodeIssueRequest struct {
	ID            string
	ConsentID     string
	SubjectID     string
	Authorization AuthorizationRequest
	ExpiresAt     time.Time
}

type CodeExchangeRequest struct {
	ExpectedStateVersion uint64
	TenantID             string
	ClientID             string
	RedirectURI          string
	Code                 string
	CodeVerifier         string
	AuthenticationMethod ClientAuthenticationMethod
}

// TokenIssueIntent is a validated instruction for a host token issuer. It is
// not a token and contains no signing key, secret or HTTP response data.
type TokenIssueIntent struct {
	TenantID        string
	ClientID        string
	SubjectID       string
	ConsentID       string
	AuthorizationID string
	Scopes          []string
	Audiences       []string
	Nonce           string
	AuthenticatedAt time.Time
}
