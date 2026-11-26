package server

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/lifetime"
	"github.com/watertreestar/authz-sdk/clientassertion"
	"github.com/watertreestar/authz-sdk/credential"
	"github.com/watertreestar/authz-sdk/credential/apikey"
	"github.com/watertreestar/authz-sdk/jose"
	"github.com/watertreestar/authz-sdk/keyring"
	"github.com/watertreestar/authz-sdk/middleware/httpauth"
)

// Machine-client data are host-owned; key/replay reads share their own lock so
// cryptographic callbacks never recursively acquire Database.mu.
type machineClients struct {
	mu       sync.Mutex
	clients  map[string]core.Client
	public   map[string]jose.JWK
	replay   map[string]time.Time
	keyState keyring.State
	signers  map[string]crypto.Signer
	issuer   string
}

func (s *machineClients) ResolveClient(_ context.Context, id string) (core.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.clients[id]
	if !ok || !c.Enabled {
		return core.Client{}, core.ErrInvalidClient
	}
	return c, nil
}
func (s *machineClients) ResolveClientKey(_ context.Context, id, kid string, alg keyring.Algorithm) (crypto.PublicKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, ok := s.public[id]
	if !ok || k.KeyID != kid || k.Algorithm != string(alg) {
		return nil, clientassertion.ErrInvalid
	}
	return k.PublicKey()
}
func (s *machineClients) ValidateAssertionID(_ context.Context, id, jti string, until time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := id + "/" + jti
	if t, ok := s.replay[key]; ok && time.Now().Before(t) {
		return clientassertion.ErrReplay
	}
	s.replay[key] = until
	return nil
}
func (s *machineClients) ActiveSigningKey(_ context.Context, issuer string) (keyring.Key, crypto.Signer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.keyState.Keys {
		if k.Issuer == issuer && k.Status == keyring.StatusActive {
			return k, s.signers[k.ID], nil
		}
	}
	return keyring.Key{}, nil, jose.ErrKeyUnavailable
}
func (s *machineClients) ResolveVerificationKey(_ context.Context, issuer, id, alg string) (keyring.Key, crypto.PublicKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, ok := s.keyState.Find(issuer, id)
	signer := s.signers[id]
	if !ok || signer == nil || string(k.Algorithm) != alg {
		return keyring.Key{}, nil, jose.ErrKeyUnavailable
	}
	return k, signer.Public(), nil
}
func (s *machineClients) newKey(id string) (keyring.Key, crypto.Signer, error) {
	private, e := rsa.GenerateKey(rand.Reader, 2048)
	now := time.Now().UTC()
	return keyring.Key{ID: id, Issuer: s.issuer, Algorithm: keyring.AlgorithmRS256, NotBefore: now.Add(-time.Minute), SignUntil: now.Add(time.Hour), VerifyUntil: now.Add(2 * time.Hour)}, private, e
}

type combinedClientVerifier struct {
	assertions  *clientassertion.Verifier
	credentials credentialSnapshot
	clients     *machineClients
}

func (v combinedClientVerifier) VerifyClientCredential(ctx context.Context, c core.ClientCredential) (core.Client, error) {
	if c.Type == clientassertion.CredentialType {
		return v.assertions.VerifyClientCredential(ctx, c)
	}
	secret, e := apikey.NewClientCredentialVerifier(v.credentials, v.clients, digestKeys{})
	if e != nil {
		return core.Client{}, e
	}
	return secret.VerifyClientCredential(ctx, c)
}

func (h *Host) registerMachineClients() error {
	s := &machineClients{clients: map[string]core.Client{}, public: map[string]jose.JWK{}, replay: map[string]time.Time{}, signers: map[string]crypto.Signer{}, issuer: h.issuerURL + "/machine"}
	h.DB.domains.MachineClients = s
	km := keyring.NewMachine()
	first, signer, e := s.newKey("machine-1")
	if e != nil {
		return e
	}
	s.keyState, _, e = km.Add(s.keyState, first, "bootstrap")
	if e != nil {
		return e
	}
	s.keyState, _, e = km.Activate(s.keyState, s.issuer, first.ID, "bootstrap")
	if e != nil {
		return e
	}
	s.signers[first.ID] = signer
	issuer, e := jose.NewIssuer(jose.IssuerConfig{Issuer: s.issuer, Algorithm: keyring.AlgorithmRS256, Keys: s, MaxTokenTTL: time.Hour})
	if e != nil {
		return e
	}
	verifier, e := jose.NewVerifier(jose.VerifierConfig{Issuer: s.issuer, AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmRS256}, Keys: s, MaxTokenTTL: time.Hour})
	if e != nil {
		return e
	}
	assertions, e := clientassertion.NewVerifier(clientassertion.Config{Audience: h.issuerURL + "/machine/token", AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmRS256, keyring.AlgorithmEdDSA}, Keys: s, Clients: s, Replay: s, MaxTTL: time.Minute})
	if e != nil {
		return e
	}
	reg := core.NewRegistry()
	if e = reg.RegisterCapability(core.Capability{Code: "jobs", Name: "Jobs"}); e != nil {
		return e
	}
	if e = reg.RegisterPermission(core.Permission{Code: "jobs:run", Name: "Run jobs", Capability: "jobs"}); e != nil {
		return e
	}
	h.admin("POST /admin/machine/clients", func(r *http.Request) (any, []any, error) {
		v, e := body[struct {
			ID, TenantID string
			Key          *jose.JWK
		}](r)
		if e != nil {
			return nil, nil, e
		}
		if v.ID == "" || v.TenantID == "" {
			return nil, nil, core.ErrInvalidClient
		}
		if v.Key != nil {
			if _, e = v.Key.PublicKey(); e != nil {
				return nil, nil, e
			}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, ok := s.clients[v.ID]; ok {
			return nil, nil, core.ErrInvalidClient
		}
		c := core.Client{ID: v.ID, Name: v.ID, TenantID: v.TenantID, Enabled: true, GrantedScopes: []string{"jobs:run"}, AllowedAudiences: []string{"jobs-api"}}
		if v.Key != nil {
			s.clients[v.ID] = c
			s.public[v.ID] = *v.Key
			return map[string]string{"id": v.ID}, nil, nil
		}
		gen, e := apikey.NewClientSecretGenerator(digestKeys{})
		if e != nil {
			return nil, nil, e
		}
		issued, e := gen.Generate(r.Context(), random(), credential.SubjectRef{Type: credential.SubjectService, ID: v.ID, TenantID: v.TenantID}, time.Now().Add(time.Hour))
		if e != nil {
			return nil, nil, e
		}
		next, ev, e := credential.NewMachine().Register(h.DB.domains.Credentials, issued.Record, "admin")
		if e != nil {
			return nil, nil, e
		}
		h.DB.domains.Credentials = next
		s.clients[v.ID] = c
		return map[string]string{"id": v.ID, "secret": issued.Plaintext, "credential_id": issued.Record.ID}, events(ev), nil
	})
	h.admin("POST /admin/machine/clients/{id}/disable", func(r *http.Request) (any, []any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		c, ok := s.clients[r.PathValue("id")]
		if !ok {
			return nil, nil, core.ErrInvalidClient
		}
		c.Enabled = false
		s.clients[c.ID] = c
		return map[string]bool{"disabled": true}, nil, nil
	})
	h.mux.HandleFunc("POST /machine/token", func(w http.ResponseWriter, r *http.Request) {
		if r.ParseForm() != nil || r.PostForm.Get("grant_type") != "client_credentials" {
			oauthError(w, 400, "unsupported_grant_type")
			return
		}
		id, secret, basic := r.BasicAuth()
		kind := string(credential.KindClientSecret)
		if !basic {
			id = r.PostForm.Get("client_id")
			secret = r.PostForm.Get("client_assertion")
			kind = clientassertion.CredentialType
			if r.PostForm.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
				oauthError(w, 400, "invalid_request")
				return
			}
		}
		h.DB.mu.Lock()
		defer h.DB.mu.Unlock()
		ttl := 5 * time.Minute
		service, e := core.NewClientCredentialsService(reg, combinedClientVerifier{assertions: assertions, credentials: credentialSnapshot{h.DB.domains.Credentials}, clients: s}, issuer, lifetime.Policy{AccessTokenTTL: &ttl})
		if e != nil {
			oauthError(w, 500, "server_error")
			return
		}
		tok, e := service.Exchange(r.Context(), core.AccessTokenRequest{Credential: core.ClientCredential{ClientID: id, Type: kind, Value: secret}, Audience: r.PostForm.Get("audience"), Scopes: strings.Fields(r.PostForm.Get("scope"))})
		if e != nil {
			oauthError(w, 401, "invalid_client_or_grant")
			return
		}
		writeJSON(w, 200, map[string]any{"access_token": tok.Value, "token_type": "Bearer", "expires_in": 300})
	})
	h.mux.HandleFunc("GET /machine/jwks", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		set := jose.JWKS{}
		for _, k := range s.keyState.Keys {
			if k.CanVerify(time.Now()) {
				j, e := jose.PublicJWK(k.ID, s.signers[k.ID].Public())
				if e == nil {
					set.Keys = append(set.Keys, j)
				}
			}
		}
		writeJSON(w, 200, set)
	})
	h.mux.HandleFunc("POST /machine/jobs", func(w http.ResponseWriter, r *http.Request) {
		raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			oauthError(w, 401, "invalid_token")
			return
		}
		i, e := verifier.VerifyToken(r.Context(), raw, "jobs-api")
		if e != nil {
			oauthError(w, 401, "invalid_token")
			return
		}
		c, e := s.ResolveClient(r.Context(), i.ClientID)
		if e != nil || c.TenantID != i.Subject.TenantID || i.Subject.Type != authn.PrincipalService {
			oauthError(w, 401, "invalid_token")
			return
		}
		if i.Subject.TenantID != r.Header.Get("X-Tenant") {
			oauthError(w, 403, "tenant_denied")
			return
		}
		found := false
		for _, scope := range i.Scopes {
			if scope == "jobs:run" {
				found = true
			}
		}
		if !found {
			oauthError(w, 403, "scope_denied")
			return
		}
		writeJSON(w, 200, map[string]string{"subject": i.Subject.ID, "job_id": random()})
	})
	h.admin("POST /admin/machine/keys/rotate", func(r *http.Request) (any, []any, error) {
		key, signer, e := s.newKey(random())
		if e != nil {
			return nil, nil, e
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		next, ev, e := km.Rotate(s.keyState, key, "security-admin")
		if e == nil {
			s.keyState = next
			s.signers[key.ID] = signer
		}
		return map[string]string{"kid": key.ID}, events(ev), e
	})
	h.admin("POST /admin/machine/keys/{id}/revoke", func(r *http.Request) (any, []any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		next, ev, e := km.Revoke(s.keyState, s.issuer, r.PathValue("id"), "security-admin")
		if e == nil {
			s.keyState = next
		}
		return map[string]bool{"revoked": e == nil}, events(ev), e
	})
	return nil
}

const demoHMACSecret = "example-only-hmac-secret-32-bytes!"

type hmacAdapter struct {
	mu   sync.Mutex
	used map[string]time.Time
}

func (a *hmacAdapter) VerifyHMAC(_ context.Context, r authn.HMACRequest, canonical []byte, signature string) (authn.HMACIdentity, error) {
	m := hmac.New(sha256.New, []byte(demoHMACSecret))
	m.Write(canonical)
	sig, e := base64.RawURLEncoding.DecodeString(signature)
	if e != nil || !hmac.Equal(sig, m.Sum(nil)) || r.KeyID != "demo-service" {
		return authn.HMACIdentity{}, authn.ErrInvalidCredentials
	}
	return authn.HMACIdentity{Principal: authn.Principal{Type: authn.PrincipalService, ID: "signed-worker", TenantID: "acme"}, CredentialID: r.KeyID, Assurance: 2}, nil
}
func (a *hmacAdapter) UseHMACNonce(_ context.Context, id, nonce string, until time.Time) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	key := id + "/" + nonce
	if t, ok := a.used[key]; ok && time.Now().Before(t) {
		return false, nil
	}
	a.used[key] = until
	return true, nil
}
func (h *Host) registerHMAC() error {
	a := &hmacAdapter{used: map[string]time.Time{}}
	h.DB.domains.HMAC = a
	authenticator, e := authn.NewHMACAuthenticator(a, a)
	if e != nil {
		return e
	}
	manager, e := authn.NewManager(authn.ModeFirst, authenticator)
	if e != nil {
		return e
	}
	handler := httpauth.Authentication(manager, httpauth.RequestConfig{TenantID: "acme", HMAC: &httpauth.HMACRequestConfig{}})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, e := io.ReadAll(r.Body)
		if e != nil {
			oauthError(w, 400, "invalid_request")
			return
		}
		writeJSON(w, 200, map[string]string{"body": string(data)})
	}))
	h.mux.Handle("/signed/", handler)
	return nil
}
