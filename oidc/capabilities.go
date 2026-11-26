package oidc

import (
	"github.com/watertreestar/authz-sdk/keyring"
	"github.com/watertreestar/authz-sdk/oauthflow"
)

func validateAuthMetadata(methods, algorithms []string, allowNone bool) error {
	if len(methods) == 0 {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, m := range methods {
		if seen[m] {
			return ErrInvalid
		}
		seen[m] = true
		if m != "client_secret_basic" && m != "private_key_jwt" && m != "tls_client_auth" && m != "self_signed_tls_client_auth" && !(allowNone && m == "none") {
			return ErrInvalid
		}
	}
	if has(methods, "private_key_jwt") && len(algorithms) == 0 {
		return ErrInvalid
	}
	for _, a := range algorithms {
		if a != "RS256" && a != "EdDSA" {
			return ErrInvalid
		}
	}
	return nil
}

// Capabilities describes actually wired host adapters, not requested features.
// ValidateCapabilities is required before publishing discovery. Each advertised
// signing algorithm must have a configured issuer/key provider.
type Capabilities struct {
	Issuer                                                string
	IDTokenAlgorithms                                     []keyring.Algorithm
	TokenAuthMethods, TokenAuthAlgorithms                 []string
	RevocationAuthMethods, RevocationAuthAlgorithms       []string
	IntrospectionAuthMethods, IntrospectionAuthAlgorithms []string
	UserInfo, Logout, Revocation, Introspection           bool
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[string]bool{}
	for _, v := range a {
		if seen[v] || !has(b, v) {
			return false
		}
		seen[v] = true
	}
	return true
}
func (m Metadata) ValidateCapabilities(c Capabilities, clients []oauthflow.ClientDefinition) error {
	if err := m.Validate(); err != nil {
		return err
	}
	algs := make([]string, len(c.IDTokenAlgorithms))
	for i, a := range c.IDTokenAlgorithms {
		algs[i] = string(a)
	}
	if m.Issuer != c.Issuer || !sameSet(m.IDTokenSigningAlgorithmsSupported, algs) ||
		!sameSet(m.TokenEndpointAuthMethodsSupported, c.TokenAuthMethods) || !sameSet(m.TokenEndpointAuthSigningAlgorithmsSupported, c.TokenAuthAlgorithms) ||
		!sameSet(m.RevocationEndpointAuthMethodsSupported, c.RevocationAuthMethods) || !sameSet(m.RevocationEndpointAuthSigningAlgorithmsSupported, c.RevocationAuthAlgorithms) ||
		!sameSet(m.IntrospectionEndpointAuthMethodsSupported, c.IntrospectionAuthMethods) || !sameSet(m.IntrospectionEndpointAuthSigningAlgorithmsSupported, c.IntrospectionAuthAlgorithms) ||
		(m.UserInfoEndpoint != "") != c.UserInfo || (m.EndSessionEndpoint != "") != c.Logout || (m.RevocationEndpoint != "") != c.Revocation || (m.IntrospectionEndpoint != "") != c.Introspection {
		return ErrInvalid
	}
	for _, client := range clients {
		if client.Status != oauthflow.ClientActive {
			continue
		}
		if has(client.AllowedScopes, "openid") && client.PKCEPolicy != oauthflow.PKCERequired {
			return ErrInvalid
		}
		for _, g := range client.GrantTypes {
			if !has(m.GrantTypesSupported, string(g)) {
				return ErrInvalid
			}
		}
		for _, scope := range client.AllowedScopes {
			if !has(m.ScopesSupported, scope) {
				return ErrInvalid
			}
		}
		for _, a := range client.AuthenticationMethods {
			// Internal mTLS is mapped to the actual host's standard TLS method(s).
			if a == oauthflow.AuthMethodMTLS {
				if !has(c.TokenAuthMethods, "tls_client_auth") && !has(c.TokenAuthMethods, "self_signed_tls_client_auth") {
					return ErrInvalid
				}
			} else if !has(c.TokenAuthMethods, string(a)) {
				return ErrInvalid
			}
		}
	}
	return nil
}
