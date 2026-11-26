// Package server is an executable-example host, not part of the SDK core.
// It uses a mutex-protected in-memory database and real HTTP protocol adapters.
package server

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/challenge"
	"github.com/watertreestar/authz-sdk/federation/oidcclient"
	"github.com/watertreestar/authz-sdk/jose"
	"github.com/watertreestar/authz-sdk/keyring"
	"github.com/watertreestar/authz-sdk/oauthflow"
	"github.com/watertreestar/authz-sdk/oidc"
	"github.com/watertreestar/authz-sdk/replay"
)

const ClientID = "example-client"
const ClientSecret = "example-client-secret"
const RedirectURI = "https://client.example/callback"
const PostLogoutURI = "https://client.example/logged-out"
const demoTenant = "example-demoTenant"

// Database owns all mutable data. Code consumption, session binding and token
// tracking are committed together; no SDK package owns or accesses this store.
type Database struct {
	mu             sync.Mutex
	replayMu       sync.Mutex // replay reservations may occur inside a domain transaction
	oauth          oauthflow.State
	tokens         oidc.TokenState
	sessions       map[string]session
	codes          map[string]string
	replay         map[string]time.Time
	domains        domainDatabase
	FailNextCommit bool // fault injection, set using FailCommit for concurrent tests
}

func (db *Database) Reserve(_ context.Context, namespace, key string, expiresAt time.Time) (bool, error) {
	if err := replay.ValidateReservation(namespace, key, expiresAt); err != nil {
		return false, err
	}
	db.replayMu.Lock()
	defer db.replayMu.Unlock()
	composite := namespace + "\x00" + key
	if current, exists := db.replay[composite]; exists && current.After(time.Now()) {
		return false, nil
	}
	db.replay[composite] = expiresAt
	return true, nil
}

type session struct {
	binding         oidc.SessionBinding
	nonce           string
	authenticatedAt time.Time
}

func (db *Database) FailCommit() { db.mu.Lock(); defer db.mu.Unlock(); db.FailNextCommit = true }
func (db *Database) fail() bool {
	if db.FailNextCommit {
		db.FailNextCommit = false
		return true
	}
	return false
}
func (db *Database) LoadTokens(context.Context) (oidc.TokenState, error) {
	db.mu.Lock()
	defer db.mu.Unlock()
	return db.tokens.Clone(), nil
}
func (db *Database) CommitTokens(_ context.Context, expected uint64, next oidc.TokenState) error {
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.fail() {
		return errors.New("injected commit failure")
	}
	if expected != db.tokens.Version {
		return oidc.ErrStateConflict
	}
	db.tokens = next.Clone()
	return nil
}

type keys struct {
	metadata keyring.Key
	private  *rsa.PrivateKey
}

func (k keys) ActiveSigningKey(context.Context, string) (keyring.Key, crypto.Signer, error) {
	return k.metadata, k.private, nil
}
func (k keys) ResolveVerificationKey(_ context.Context, issuer, id, alg string) (keyring.Key, crypto.PublicKey, error) {
	if issuer != k.metadata.Issuer || id != k.metadata.ID || alg != "RS256" {
		return keyring.Key{}, nil, jose.ErrKeyUnavailable
	}
	return k.metadata, &k.private.PublicKey, nil
}

type operations struct{}

func (operations) Authorize(_ context.Context, c oidc.Caller, _ oidc.Operation) error {
	if c.TenantID != demoTenant || c.ClientID != ClientID {
		return oidc.ErrDenied
	}
	return nil
}

type profile struct{}

func (profile) UserInfo(_ context.Context, i core.TokenIdentity) (map[string]any, error) {
	if i.Subject.TenantID != demoTenant || i.Subject.ID != "alice" {
		return nil, oidc.ErrDenied
	}
	return map[string]any{"name": "Alice", "email": "alice@example.test", "email_verified": true, "password": "must-not-leak"}, nil
}

type clientAuthentication struct{}

func (clientAuthentication) VerifyClientAuthentication(_ context.Context, c oauthflow.ClientDefinition, input oauthflow.ClientAuthenticationInput) (oauthflow.ClientAuthenticationEvidence, error) {
	if c.ID != ClientID || input.Method != oauthflow.AuthMethodClientSecretBasic || !equal(input.Credential, ClientSecret) {
		return oauthflow.ClientAuthenticationEvidence{}, oidc.ErrDenied
	}
	return oauthflow.ClientAuthenticationEvidence{ClientID: c.ID, Method: input.Method, VerificationID: random(), VerifiedAt: time.Now()}, nil
}

// Host is configured before serving; exported Database supports failure testing.
type Host struct {
	DB                 *Database
	issuerURL          string
	machine            *oauthflow.Machine
	issuer             *jose.Issuer
	verifier           *jose.Verifier
	backend            oidc.StatefulBackend
	metadata           oidc.Metadata
	jwks               jose.JWKS
	challenges         challenge.Consumer
	externalOIDC       *oidcclient.Client
	externalProviderID string
	externalAttempts   map[string]externalAttempt
	mux                *http.ServeMux
}

func New(issuerURL string) (*Host, error) {
	db := &Database{sessions: map[string]session{}, codes: map[string]string{}, replay: map[string]time.Time{}}
	h := &Host{DB: db, issuerURL: issuerURL, machine: oauthflow.NewMachine(), mux: http.NewServeMux()}
	h.challenges, _ = challenge.NewReplayConsumer(db, time.Now)
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	k := keys{metadata: keyring.Key{ID: "example-rsa", Issuer: issuerURL, Algorithm: keyring.AlgorithmRS256, Status: keyring.StatusActive, NotBefore: now.Add(-time.Minute), SignUntil: now.Add(24 * time.Hour), VerifyUntil: now.Add(25 * time.Hour)}, private: private}
	h.issuer, err = jose.NewIssuer(jose.IssuerConfig{Issuer: issuerURL, Algorithm: keyring.AlgorithmRS256, Keys: k, MaxTokenTTL: time.Hour})
	if err != nil {
		return nil, err
	}
	h.backend = oidc.StatefulBackend{Store: db, Authorizer: operations{}}
	h.verifier, err = jose.NewVerifier(jose.VerifierConfig{Issuer: issuerURL, AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmRS256}, Keys: k, MaxTokenTTL: time.Hour, StatusValidator: h.backend})
	if err != nil {
		return nil, err
	}
	client := oauthflow.ClientDefinition{ID: ClientID, TenantID: demoTenant, AppID: "example-app", Name: "OIDC example", Type: oauthflow.ClientConfidential, RedirectURIs: []string{RedirectURI}, GrantTypes: []oauthflow.GrantType{oauthflow.GrantAuthorizationCode}, AuthenticationMethods: []oauthflow.ClientAuthenticationMethod{oauthflow.AuthMethodClientSecretBasic}, AllowedScopes: []string{"openid", "profile", "email"}, AllowedAudiences: []string{"userinfo"}, PKCEPolicy: oauthflow.PKCERequired}
	db.oauth, _, err = h.machine.RegisterClient(db.oauth, client, "bootstrap")
	if err != nil {
		return nil, err
	}
	db.oauth, _, err = h.machine.ActivateClient(db.oauth, ClientID, "bootstrap")
	if err != nil {
		return nil, err
	}
	h.metadata, err = oidc.NewMetadata(issuerURL, issuerURL+"/authorize", issuerURL+"/token", issuerURL+"/jwks", []string{"RS256"})
	if err != nil {
		return nil, err
	}
	h.metadata.ScopesSupported = []string{"openid", "profile", "email"}
	h.metadata.TokenEndpointAuthMethodsSupported = []string{"client_secret_basic"}
	h.metadata.UserInfoEndpoint = issuerURL + "/userinfo"
	h.metadata.EndSessionEndpoint = issuerURL + "/logout"
	h.metadata.RevocationEndpoint = issuerURL + "/revoke"
	h.metadata.RevocationEndpointAuthMethodsSupported = []string{"client_secret_basic"}
	h.metadata.IntrospectionEndpoint = issuerURL + "/introspect"
	h.metadata.IntrospectionEndpointAuthMethodsSupported = []string{"client_secret_basic"}
	err = h.metadata.ValidateCapabilities(oidc.Capabilities{Issuer: issuerURL, IDTokenAlgorithms: []keyring.Algorithm{keyring.AlgorithmRS256}, TokenAuthMethods: []string{"client_secret_basic"}, RevocationAuthMethods: []string{"client_secret_basic"}, IntrospectionAuthMethods: []string{"client_secret_basic"}, UserInfo: true, Logout: true, Revocation: true, Introspection: true}, db.oauth.Clients)
	if err != nil {
		return nil, err
	}
	jwk, err := jose.PublicJWK(k.metadata.ID, &private.PublicKey)
	if err != nil {
		return nil, err
	}
	h.jwks = jose.JWKS{Keys: []jose.JWK{jwk}}
	h.mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, h.metadata) })
	h.mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, h.jwks) })
	h.mux.HandleFunc("POST /login", h.login)
	h.mux.HandleFunc("GET /authorize", h.authorize)
	h.mux.HandleFunc("POST /token", h.token)
	h.mux.HandleFunc("GET /userinfo", h.userinfo)
	h.mux.HandleFunc("POST /revoke", h.revoke)
	h.mux.HandleFunc("POST /introspect", h.introspect)
	h.mux.HandleFunc("POST /logout", h.logout)
	if err := h.registerDomains(); err != nil {
		return nil, err
	}
	return h, nil
}
func (h *Host) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if r.TLS == nil {
		oauthError(w, 400, "invalid_request")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	h.mux.ServeHTTP(w, r)
}
func equal(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
func random() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func oauthError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}
func authenticate(w http.ResponseWriter, r *http.Request) (oidc.Caller, bool) {
	id, secret, ok := r.BasicAuth()
	if !ok || !equal(id, ClientID) || !equal(secret, ClientSecret) {
		w.Header().Set("WWW-Authenticate", `Basic realm="oidc-example"`)
		oauthError(w, 401, "invalid_client")
		return oidc.Caller{}, false
	}
	return oidc.Caller{TenantID: demoTenant, ClientID: id}, true
}

// The example's login stands in for a real authentication/consent UI. Never
// deploy the fixed demo credentials or this deliberately simplified UX.
func (h *Host) login(w http.ResponseWriter, r *http.Request) {
	user, password, ok := r.BasicAuth()
	if !ok || !equal(user, "alice") || !equal(password, "alice-password") {
		oauthError(w, 401, "access_denied")
		return
	}
	sid := random()
	now := time.Now().UTC().Truncate(time.Second)
	h.DB.mu.Lock()
	h.DB.sessions[sid] = session{authenticatedAt: now, binding: oidc.SessionBinding{Issuer: h.issuerURL, ClientID: ClientID, TenantID: demoTenant, AccountID: user, SessionID: sid, AppID: "example-app", Active: true, ExpiresAt: now.Add(time.Hour)}}
	h.DB.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "example_session", Value: sid, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 3600})
	w.WriteHeader(204)
}
func (h *Host) authorize(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("example_session")
	if err != nil {
		oauthError(w, 401, "login_required")
		return
	}
	q := r.URL.Query()
	now := time.Now().UTC()
	h.DB.mu.Lock()
	defer h.DB.mu.Unlock()
	s, ok := h.DB.sessions[cookie.Value]
	if !ok || !s.binding.Active || !now.Before(s.binding.ExpiresAt) {
		oauthError(w, 401, "login_required")
		return
	}
	request, err := oidc.PrepareAuthorization(h.machine, h.DB.oauth, oidc.AuthorizationPolicy{TenantID: demoTenant, ClientID: ClientID, Audiences: []string{"userinfo"}}, oauthflow.AuthorizationRequest{ClientID: q.Get("client_id"), RedirectURI: q.Get("redirect_uri"), ResponseType: q.Get("response_type"), Scopes: strings.Fields(q.Get("scope")), State: q.Get("state"), Nonce: q.Get("nonce"), CodeChallenge: q.Get("code_challenge"), CodeChallengeMethod: q.Get("code_challenge_method")}, now)
	if err != nil {
		oauthError(w, 400, "invalid_request")
		return
	}
	// A registered demo user explicitly approves the scopes in this test host.
	// Real hosts replace this with request-bound, CSRF-protected consent UI.
	if q.Get("consent") != "approve" {
		oauthError(w, 403, "consent_required")
		return
	}
	consentID, codeID, code := random(), random(), random()
	next, _, err := h.machine.RequestConsent(h.DB.oauth, oauthflow.Consent{ID: consentID, SubjectID: "alice", ExpiresAt: now.Add(time.Hour)}, request, "alice")
	if err != nil {
		oauthError(w, 400, "invalid_request")
		return
	}
	next, _, err = h.machine.ApproveConsent(next, consentID, request.Scopes, request.Audiences, "alice")
	if err != nil {
		oauthError(w, 400, "invalid_request")
		return
	}
	next, _, err = h.machine.IssueAuthorizationCode(next, code, oauthflow.CodeIssueRequest{ID: codeID, ConsentID: consentID, SubjectID: "alice", Authorization: request, Authentication: oauthflow.SubjectAuthenticationEvidence{TenantID: demoTenant, SubjectID: "alice", AuthenticatedAt: s.authenticatedAt, Methods: []string{"pwd"}, Assurance: 1}, ExpiresAt: now.Add(time.Minute)}, "alice")
	if err != nil {
		oauthError(w, 400, "invalid_request")
		return
	}
	if h.DB.fail() {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	h.DB.oauth = next
	// Bind the code to its session without storing code plaintext.
	h.DB.codes[codeID] = cookie.Value
	s.nonce = request.Nonce
	h.DB.sessions[cookie.Value] = s
	callback, _ := url.Parse(request.RedirectURI)
	values := callback.Query()
	values.Set("code", code)
	values.Set("state", request.State)
	callback.RawQuery = values.Encode()
	http.Redirect(w, r, callback.String(), 302)
}
