// Package oidc provides transport-neutral OpenID Connect authorization-code
// protocol components. It owns no HTTP server, network client or persistence.
package oidc

import (
	"net/url"
	"strings"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

var (
	ErrInvalid      = sdkerr.New(sdkerr.CodeTokenInvalid, sdkerr.ClassInvalidArgument, "invalid oidc request")
	ErrDenied       = sdkerr.New(sdkerr.CodeAuthorizationDenied, sdkerr.ClassPermissionDenied, "oidc operation denied")
	ErrInvalidToken = sdkerr.New(sdkerr.CodeTokenInvalid, sdkerr.ClassUnauthenticated, "invalid oidc access token")
)

type Metadata struct {
	Issuer                                              string   `json:"issuer"`
	AuthorizationEndpoint                               string   `json:"authorization_endpoint"`
	TokenEndpoint                                       string   `json:"token_endpoint"`
	JWKSURI                                             string   `json:"jwks_uri"`
	UserInfoEndpoint                                    string   `json:"userinfo_endpoint,omitempty"`
	EndSessionEndpoint                                  string   `json:"end_session_endpoint,omitempty"`
	RevocationEndpoint                                  string   `json:"revocation_endpoint,omitempty"`
	IntrospectionEndpoint                               string   `json:"introspection_endpoint,omitempty"`
	ResponseTypesSupported                              []string `json:"response_types_supported"`
	SubjectTypesSupported                               []string `json:"subject_types_supported"`
	IDTokenSigningAlgorithmsSupported                   []string `json:"id_token_signing_alg_values_supported"`
	ScopesSupported                                     []string `json:"scopes_supported"`
	GrantTypesSupported                                 []string `json:"grant_types_supported"`
	CodeChallengeMethodsSupported                       []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethodsSupported                   []string `json:"token_endpoint_auth_methods_supported"`
	TokenEndpointAuthSigningAlgorithmsSupported         []string `json:"token_endpoint_auth_signing_alg_values_supported,omitempty"`
	RevocationEndpointAuthMethodsSupported              []string `json:"revocation_endpoint_auth_methods_supported,omitempty"`
	RevocationEndpointAuthSigningAlgorithmsSupported    []string `json:"revocation_endpoint_auth_signing_alg_values_supported,omitempty"`
	IntrospectionEndpointAuthMethodsSupported           []string `json:"introspection_endpoint_auth_methods_supported,omitempty"`
	IntrospectionEndpointAuthSigningAlgorithmsSupported []string `json:"introspection_endpoint_auth_signing_alg_values_supported,omitempty"`
}

// NewMetadata advertises only the authorization-code/S256 and public-subject
// profile. Optional endpoints must be set explicitly and validated by the host;
// an empty optional URL means the capability is not advertised.
func NewMetadata(issuer, authorize, token, jwks string, algorithms []string) (Metadata, error) {
	m := Metadata{Issuer: issuer, AuthorizationEndpoint: authorize, TokenEndpoint: token, JWKSURI: jwks,
		ResponseTypesSupported: []string{"code"}, SubjectTypesSupported: []string{"public"},
		IDTokenSigningAlgorithmsSupported: append([]string(nil), algorithms...), ScopesSupported: []string{"openid"},
		GrantTypesSupported: []string{"authorization_code"}, CodeChallengeMethodsSupported: []string{"S256"},
		TokenEndpointAuthMethodsSupported: []string{"none"}}
	return m, m.Validate()
}
func (m Metadata) Validate() error {
	for _, s := range []string{m.Issuer, m.AuthorizationEndpoint, m.TokenEndpoint, m.JWKSURI} {
		if !secureURL(s) {
			return ErrInvalid
		}
	}
	issuer, _ := url.Parse(m.Issuer)
	if issuer.RawQuery != "" || issuer.ForceQuery {
		return ErrInvalid
	}
	for _, s := range []string{m.UserInfoEndpoint, m.EndSessionEndpoint, m.RevocationEndpoint, m.IntrospectionEndpoint} {
		if s != "" && !secureURL(s) {
			return ErrInvalid
		}
	}
	if !exact(m.ResponseTypesSupported, "code") || !exact(m.SubjectTypesSupported, "public") || !exact(m.CodeChallengeMethodsSupported, "S256") || !has(m.IDTokenSigningAlgorithmsSupported, "RS256") || !has(m.ScopesSupported, "openid") || !has(m.GrantTypesSupported, "authorization_code") || len(m.TokenEndpointAuthMethodsSupported) == 0 {
		return ErrInvalid
	}
	for _, a := range m.IDTokenSigningAlgorithmsSupported {
		if a != "RS256" && a != "EdDSA" {
			return ErrInvalid
		}
	}
	for _, g := range m.GrantTypesSupported {
		if g != "authorization_code" && g != "refresh_token" && g != "client_credentials" {
			return ErrInvalid
		}
	}
	if err := validateAuthMetadata(m.TokenEndpointAuthMethodsSupported, m.TokenEndpointAuthSigningAlgorithmsSupported, true); err != nil {
		return err
	}
	for _, endpoint := range []struct {
		url                 string
		methods, algorithms []string
	}{
		{m.RevocationEndpoint, m.RevocationEndpointAuthMethodsSupported, m.RevocationEndpointAuthSigningAlgorithmsSupported},
		{m.IntrospectionEndpoint, m.IntrospectionEndpointAuthMethodsSupported, m.IntrospectionEndpointAuthSigningAlgorithmsSupported},
	} {
		if endpoint.url == "" {
			if len(endpoint.methods)+len(endpoint.algorithms) != 0 {
				return ErrInvalid
			}
			continue
		}
		if err := validateAuthMetadata(endpoint.methods, endpoint.algorithms, false); err != nil {
			return err
		}
	}
	return nil
}
func DiscoveryURL(issuer string) (string, error) {
	if !secureURL(issuer) {
		return "", ErrInvalid
	}
	u, _ := url.Parse(issuer)
	if u.RawQuery != "" || u.ForceQuery {
		return "", ErrInvalid
	}
	return strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration", nil
}
func secureURL(s string) bool {
	u, e := url.Parse(s)
	return e == nil && u.Scheme == "https" && u.Host != "" && u.Hostname() != "" && u.User == nil && u.Fragment == "" && !strings.Contains(s, "#")
}
func has(values []string, v string) bool {
	for _, s := range values {
		if s == v {
			return true
		}
	}
	return false
}
func exact(values []string, v string) bool { return len(values) == 1 && values[0] == v }
