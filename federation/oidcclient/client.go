// Package oidcclient adapts external OIDC providers without relaxing the SDK's
// strict local jose token profile. It performs network I/O only when called.
package oidcclient

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	external "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

var ErrInvalid = errors.New("invalid external oidc authentication")

// Config is trusted server configuration, never callback input. Issuer and
// discovered endpoints must also be permitted by the host's egress policy.
type Config struct {
	Issuer, ClientID, ClientSecret, RedirectURI string
	AllowedAlgorithms                           []string
	Scopes                                      []string
	HTTPClient                                  *http.Client
}

type Client struct {
	config   Config
	oauth    oauth2.Config
	verifier *external.IDTokenVerifier
	http     *http.Client
}

// Attempt is secret server-side state. Bind it to the initiating browser,
// expire it and atomically consume it before Exchange. Do not serialize it to a URL.
type Attempt struct{ State, Nonce, Verifier string }

// Identity contains only verified claims, not upstream bearer credentials.
type Identity struct {
	Issuer, Subject, Algorithm  string
	Audiences                   []string
	AuthenticatedAt, VerifiedAt time.Time
	EmailVerified               bool
	Claims                      map[string][]string
}

func secureURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Fragment == ""
}

func New(ctx context.Context, cfg Config) (*Client, error) {
	if !secureURL(cfg.Issuer) || !secureURL(cfg.RedirectURI) || cfg.ClientID == "" {
		return nil, ErrInvalid
	}
	if len(cfg.AllowedAlgorithms) == 0 {
		cfg.AllowedAlgorithms = []string{"RS256"}
	}
	for _, alg := range cfg.AllowedAlgorithms {
		switch alg {
		case "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA":
		default:
			return nil, ErrInvalid
		}
	}
	hc := &http.Client{Timeout: 15 * time.Second}
	if cfg.HTTPClient != nil {
		*hc = *cfg.HTTPClient
	}
	// Do not follow redirects to unvalidated destinations or forward credentials.
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if hc.Timeout == 0 {
		hc.Timeout = 15 * time.Second
	}
	ctx = external.ClientContext(ctx, hc)
	provider, err := external.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, err
	}
	var metadata struct {
		JWKS string `json:"jwks_uri"`
	}
	if err := provider.Claims(&metadata); err != nil {
		return nil, err
	}
	endpoint := provider.Endpoint()
	if !secureURL(metadata.JWKS) || !secureURL(endpoint.AuthURL) || !secureURL(endpoint.TokenURL) {
		return nil, ErrInvalid
	}
	scopes := []string{"openid"}
	for _, scope := range cfg.Scopes {
		if scope != "openid" {
			scopes = append(scopes, scope)
		}
	}
	return &Client{config: cfg, http: hc, oauth: oauth2.Config{ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, RedirectURL: cfg.RedirectURI, Endpoint: endpoint, Scopes: scopes}, verifier: provider.VerifierContext(ctx, &external.Config{ClientID: cfg.ClientID, SupportedSigningAlgs: append([]string(nil), cfg.AllowedAlgorithms...)})}, nil
}

func (c *Client) Begin() (string, Attempt) {
	a := Attempt{State: oauth2.GenerateVerifier(), Nonce: oauth2.GenerateVerifier(), Verifier: oauth2.GenerateVerifier()}
	return c.oauth.AuthCodeURL(a.State, external.Nonce(a.Nonce), oauth2.S256ChallengeOption(a.Verifier)), a
}

func (c *Client) Exchange(ctx context.Context, a Attempt, state, code string) (Identity, error) {
	if a.State == "" || a.Nonce == "" || a.Verifier == "" || code == "" || subtle.ConstantTimeCompare([]byte(a.State), []byte(state)) != 1 {
		return Identity{}, ErrInvalid
	}
	ctx = external.ClientContext(ctx, c.http)
	token, err := c.oauth.Exchange(ctx, code, oauth2.VerifierOption(a.Verifier))
	if err != nil {
		return Identity{}, ErrInvalid
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok {
		return Identity{}, ErrInvalid
	}
	id, err := c.verifier.Verify(ctx, raw)
	if err != nil || id.Issuer != c.config.Issuer || id.Subject == "" || subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(a.Nonce)) != 1 {
		return Identity{}, ErrInvalid
	}
	var claims map[string]json.RawMessage
	if id.Claims(&claims) != nil {
		return Identity{}, ErrInvalid
	}
	var azp string
	if value, ok := claims["azp"]; ok {
		if json.Unmarshal(value, &azp) != nil || azp != c.config.ClientID {
			return Identity{}, ErrInvalid
		}
	}
	if len(id.Audience) > 1 && azp == "" {
		return Identity{}, ErrInvalid
	}
	if id.AccessTokenHash != "" && id.VerifyAccessToken(token.AccessToken) != nil {
		return Identity{}, ErrInvalid
	}
	now := time.Now().UTC()
	if id.IssuedAt.IsZero() || id.IssuedAt.After(now.Add(time.Minute)) {
		return Identity{}, ErrInvalid
	}
	// auth_time is optional in a normal code flow; use verification time for
	// local evidence when absent, rather than inventing an upstream auth_time.
	authenticated := now
	if value, ok := claims["auth_time"]; ok {
		var seconds int64
		if json.Unmarshal(value, &seconds) != nil || seconds <= 0 {
			return Identity{}, ErrInvalid
		}
		authenticated = time.Unix(seconds, 0).UTC()
		if authenticated.After(now) {
			return Identity{}, ErrInvalid
		}
	}
	var emailVerified bool
	if value, ok := claims["email_verified"]; ok {
		if json.Unmarshal(value, &emailVerified) != nil {
			return Identity{}, ErrInvalid
		}
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(strings.Split(raw, ".")[0])
	var header struct {
		Algorithm string `json:"alg"`
	}
	if err != nil || json.Unmarshal(headerBytes, &header) != nil {
		return Identity{}, ErrInvalid
	}
	mapped := map[string][]string{}
	for name, value := range claims {
		var single string
		var multiple []string
		if json.Unmarshal(value, &single) == nil {
			mapped[name] = []string{single}
		} else if json.Unmarshal(value, &multiple) == nil {
			mapped[name] = multiple
		}
	}
	return Identity{Issuer: id.Issuer, Subject: id.Subject, Algorithm: header.Algorithm, Audiences: append([]string(nil), id.Audience...), AuthenticatedAt: authenticated, VerifiedAt: now, EmailVerified: emailVerified, Claims: mapped}, nil
}
