package oidc

import (
	"github.com/watertreestar/authz-sdk/keyring"
	"github.com/watertreestar/authz-sdk/oauthflow"
	"testing"
)

func TestDiscoveryCapabilityConsistency(t *testing.T) {
	iss := "https://issuer.example"
	if _, err := NewMetadata(iss, iss+"/auth", iss+"/token", iss+"/keys", []string{"EdDSA"}); err == nil {
		t.Fatal("missing required RS256")
	}
	m, err := NewMetadata(iss, iss+"/auth", iss+"/token", iss+"/keys", []string{"RS256"})
	if err != nil {
		t.Fatal(err)
	}
	c := Capabilities{Issuer: iss, IDTokenAlgorithms: []keyring.Algorithm{keyring.AlgorithmRS256}, TokenAuthMethods: []string{"none"}}
	client := oauthflow.ClientDefinition{Status: oauthflow.ClientActive, AllowedScopes: []string{"openid"}, PKCEPolicy: oauthflow.PKCERequired, GrantTypes: []oauthflow.GrantType{oauthflow.GrantAuthorizationCode}, AuthenticationMethods: []oauthflow.ClientAuthenticationMethod{oauthflow.AuthMethodNone}}
	if err := m.ValidateCapabilities(c, []oauthflow.ClientDefinition{client}); err != nil {
		t.Fatal(err)
	}
	client.PKCEPolicy = oauthflow.PKCEOptional
	if err := m.ValidateCapabilities(c, []oauthflow.ClientDefinition{client}); err == nil {
		t.Fatal("policy drift")
	}
	c.IDTokenAlgorithms = []keyring.Algorithm{keyring.AlgorithmEdDSA}
	if m.ValidateCapabilities(c, nil) == nil {
		t.Fatal("algorithm drift")
	}
	m.TokenEndpointAuthMethodsSupported = []string{"private_key_jwt"}
	if m.Validate() == nil {
		t.Fatal("missing auth algorithms")
	}
	m.TokenEndpointAuthSigningAlgorithmsSupported = []string{"RS256"}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	m.RevocationEndpoint = iss + "/revoke"
	if m.Validate() == nil {
		t.Fatal("missing revocation auth")
	}
	m.RevocationEndpointAuthMethodsSupported = []string{"client_secret_basic"}
	m.IntrospectionEndpoint = iss + "/introspect"
	m.IntrospectionEndpointAuthMethodsSupported = []string{"private_key_jwt"}
	if m.Validate() == nil {
		t.Fatal("missing introspection algorithms")
	}
	m.IntrospectionEndpointAuthSigningAlgorithmsSupported = []string{"EdDSA"}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
}
