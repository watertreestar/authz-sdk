package server

import (
	"context"
	"net/http"
	"time"

	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/credential"
	"github.com/watertreestar/authz-sdk/credential/apikey"
	password "github.com/watertreestar/authz-sdk/credential/password"
	"github.com/watertreestar/authz-sdk/identity"
)

type digestKeys struct{}

func (digestKeys) ActiveDigestKey(context.Context) (apikey.DigestKey, error) {
	return apikey.DigestKey{ID: "digest", Value: []byte("example-only-32-byte-digest-key!!")}, nil
}
func (k digestKeys) DigestKeyByID(ctx context.Context, id string) (apikey.DigestKey, error) {
	if id != "digest" {
		return apikey.DigestKey{}, authn.ErrInvalidCredentials
	}
	return k.ActiveDigestKey(ctx)
}

type credentialSnapshot struct{ state credential.State }

func (s credentialSnapshot) ResolveCredential(_ context.Context, k credential.Kind, id string) (credential.Record, error) {
	for _, r := range s.state.Records {
		if r.Kind == k && r.PublicID == id {
			return r, nil
		}
	}
	return credential.Record{}, credential.ErrCredentialMissing
}
func (h *Host) registerIdentity() {
	im := identity.NewMachine()
	cm := credential.NewMachine()
	h.admin("POST /admin/bindings/{id}/suspend", func(r *http.Request) (any, []any, error) {
		n, ev, ef, e := im.SetBindingStatusWithEffects(h.DB.domains.Identity, r.PathValue("id"), identity.BindingSuspended, "admin")
		if e == nil {
			h.DB.domains.Identity = n
		}
		return ef, events(ev), e
	})
	h.admin("POST /admin/passwords/rehash-check", func(r *http.Request) (any, []any, error) {
		v, e := body[struct{ ID, Password string }](r)
		if e != nil {
			return nil, nil, e
		}
		hasher, e := password.NewUnpepperedHasher(password.Params{Memory: 8192, Iterations: 2, Parallelism: 1, SaltLength: 16, KeyLength: 32})
		if e != nil {
			return nil, nil, e
		}
		for _, c := range h.DB.domains.Credentials.Records {
			if c.ID == v.ID {
				result, e := hasher.Verify(r.Context(), []byte(v.Password), c.Verifier)
				return result, nil, e
			}
		}
		return nil, nil, credential.ErrCredentialMissing
	})
	h.admin("POST /admin/accounts", func(r *http.Request) (any, []any, error) {
		v, e := body[identity.Account](r)
		if e != nil {
			return nil, nil, e
		}
		n, ev, e := im.CreateAccount(h.DB.domains.Identity, v, "admin")
		if e == nil {
			h.DB.domains.Identity = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/accounts/{tenant}/{id}/status", func(r *http.Request) (any, []any, error) {
		v, e := body[struct{ Status identity.AccountStatus }](r)
		if e != nil {
			return nil, nil, e
		}
		n, ev, e := im.SetAccountStatus(h.DB.domains.Identity, r.PathValue("tenant"), r.PathValue("id"), v.Status, "admin")
		if e == nil {
			h.DB.domains.Identity = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/passwords", func(r *http.Request) (any, []any, error) {
		v, e := body[struct{ ID, TenantID, AccountID, Identifier, Password string }](r)
		if e != nil {
			return nil, nil, e
		}
		hasher, e := password.NewUnpepperedHasher(password.Params{Memory: 8192, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32})
		if e != nil {
			return nil, nil, e
		}
		ver, e := hasher.Hash(r.Context(), []byte(v.Password))
		if e != nil {
			return nil, nil, e
		}
		cs, ev, e := cm.Register(h.DB.domains.Credentials, credential.Record{ID: v.ID, Kind: credential.KindPassword, Subject: credential.SubjectRef{Type: credential.SubjectUser, ID: v.AccountID, TenantID: v.TenantID}, Verifier: ver, Scopes: []string{"report:read"}, Audience: []string{"reports-api"}}, "admin")
		if e != nil {
			return nil, nil, e
		}
		is, iev, e := im.Bind(h.DB.domains.Identity, identity.IdentityBinding{ID: v.ID + "-binding", TenantID: v.TenantID, AppID: "console", AccountID: v.AccountID, Provider: "local", Identifier: v.Identifier, CredentialID: v.ID}, "admin")
		if e != nil {
			return nil, nil, e
		}
		h.DB.domains.Credentials = cs
		h.DB.domains.Identity = is
		return map[string]string{"id": v.ID}, append(events(ev), events(iev)...), nil
	})
	h.admin("POST /admin/credentials/{id}/revoke", func(r *http.Request) (any, []any, error) {
		n, ev, e := cm.Revoke(h.DB.domains.Credentials, r.PathValue("id"), "admin")
		if e == nil {
			h.DB.domains.Credentials = n
		}
		return map[string]bool{"revoked": e == nil}, events(ev), e
	})
	h.admin("POST /admin/api-keys", func(r *http.Request) (any, []any, error) {
		v, e := body[struct{ ID, TenantID, SubjectID string }](r)
		if e != nil {
			return nil, nil, e
		}
		g, e := apikey.NewAPIKeyGenerator(digestKeys{})
		if e != nil {
			return nil, nil, e
		}
		issued, e := g.Generate(r.Context(), v.ID, credential.SubjectRef{Type: credential.SubjectService, ID: v.SubjectID, TenantID: v.TenantID}, time.Now().Add(time.Hour))
		if e != nil {
			return nil, nil, e
		}
		issued.Record.Scopes = []string{"report:read"}
		issued.Record.Audience = []string{"reports-api"}
		n, ev, e := cm.Register(h.DB.domains.Credentials, issued.Record, "admin")
		if e == nil {
			h.DB.domains.Credentials = n
		}
		return map[string]string{"id": v.ID, "api_key": issued.Plaintext}, events(ev), e
	})
	h.mux.HandleFunc("POST /password/login", func(w http.ResponseWriter, r *http.Request) {
		v, e := body[struct{ TenantID, Identifier, Password string }](r)
		if e != nil {
			oauthError(w, 400, "invalid_request")
			return
		}
		h.DB.mu.Lock()
		defer h.DB.mu.Unlock()
		hasher, _ := password.NewUnpepperedHasher(password.Params{Memory: 8192, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32})
		a, e := authn.NewPasswordAuthenticator(identity.SnapshotPasswordResolver{Identities: h.DB.domains.Identity, Credentials: h.DB.domains.Credentials}, hasher)
		if e != nil {
			oauthError(w, 500, "server_error")
			return
		}
		result := a.Authenticate(r.Context(), authn.AuthRequest{TenantID: v.TenantID, AppID: "console", ExpectedAudience: "reports-api", Credentials: []authn.Credential{{Kind: authn.CredentialPassword, Value: v.Password, Attributes: map[string]string{"provider": "local", "identifier": v.Identifier, "app_id": "console"}}}})
		if result.Status != authn.AuthAuthenticated {
			oauthError(w, 401, "invalid_credentials")
			return
		}
		writeJSON(w, 200, map[string]any{"subject": result.SecurityContext.Principal.ID})
	})
	h.mux.HandleFunc("GET /api/jobs", func(w http.ResponseWriter, r *http.Request) {
		h.DB.mu.Lock()
		defer h.DB.mu.Unlock()
		v, _ := apikey.NewAPIKeyVerifier(credentialSnapshot{h.DB.domains.Credentials}, digestKeys{}, 1)
		a, _ := authn.NewAPIKeyAuthenticator(v)
		result := a.Authenticate(r.Context(), authn.AuthRequest{TenantID: r.Header.Get("X-Tenant"), ExpectedAudience: "reports-api", Credentials: []authn.Credential{{Kind: authn.CredentialAPIKey, Value: r.Header.Get("X-API-Key")}}})
		if result.Status != authn.AuthAuthenticated {
			oauthError(w, 401, "invalid_credentials")
			return
		}
		writeJSON(w, 200, map[string]string{"subject": result.SecurityContext.Principal.ID})
	})
}
