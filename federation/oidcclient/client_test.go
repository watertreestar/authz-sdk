package oidcclient

import (
	"context"
	"errors"
	"net/url"
	"testing"

	"golang.org/x/oauth2"
)

func TestConfigurationRejectsInsecureURLsAndAlgorithms(t *testing.T) {
	for _, cfg := range []Config{
		{Issuer: "http://id.example", ClientID: "rp", RedirectURI: "https://app.example/callback"},
		{Issuer: "https://id.example", ClientID: "rp", RedirectURI: "http://app.example/callback"},
		{Issuer: "https://user:password@id.example", ClientID: "rp", RedirectURI: "https://app.example/callback"},
		{Issuer: "https://id.example", RedirectURI: "https://app.example/callback"},
		{Issuer: "https://id.example", ClientID: "rp", RedirectURI: "https://app.example/callback", AllowedAlgorithms: []string{"none"}},
		{Issuer: "https://id.example", ClientID: "rp", RedirectURI: "https://app.example/callback", AllowedAlgorithms: []string{"HS256"}},
	} {
		if _, err := New(context.Background(), cfg); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid config: %v", err)
		}
	}
}

func TestBeginAndExchangeStatePreconditions(t *testing.T) {
	c := &Client{oauth: oauth2.Config{ClientID: "rp", RedirectURL: "https://app.example/callback", Endpoint: oauth2.Endpoint{AuthURL: "https://id.example/authorize"}, Scopes: []string{"openid"}}}
	target, a := c.Begin()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if a.State == "" || a.Nonce == "" || a.Verifier == "" || a.State == a.Nonce || q.Get("state") != a.State || q.Get("nonce") != a.Nonce || q.Get("code_challenge") != oauth2.S256ChallengeFromVerifier(a.Verifier) || q.Get("code_challenge_method") != "S256" {
		t.Fatal("invalid attempt")
	}
	for _, tc := range []struct {
		a           Attempt
		state, code string
	}{
		{a, "wrong", "code"}, {a, a.State, ""}, {Attempt{}, a.State, "code"},
	} {
		if _, err := c.Exchange(context.Background(), tc.a, tc.state, tc.code); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid attempt reached exchange")
		}
	}
}
