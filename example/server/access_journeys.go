package server

import (
	"context"
	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/appreg"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/lifetime"
	"github.com/watertreestar/authz-sdk/delegation"
	"github.com/watertreestar/authz-sdk/jose"
	"github.com/watertreestar/authz-sdk/keyring"
	"github.com/watertreestar/authz-sdk/resource"
	"net/http"
	"strings"
	"time"
)

// Access journeys share the machine issuer, but use dedicated validators for
// AppGrant and delegation. Callbacks below run inside admin's transaction lock.
func (h *Host) registerAccessJourneys() error {
	keys := h.DB.domains.MachineClients
	issuer, e := jose.NewIssuer(jose.IssuerConfig{Issuer: keys.issuer, Algorithm: keyring.AlgorithmRS256, Keys: keys, MaxTokenTTL: time.Hour})
	if e != nil {
		return e
	}
	plain, e := jose.NewVerifier(jose.VerifierConfig{Issuer: keys.issuer, AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmRS256}, Keys: keys, MaxTokenTTL: time.Hour})
	if e != nil {
		return e
	}
	status, e := appreg.NewAppGrantTokenStatusValidator(appreg.AppGrantStateResolverFunc(func(context.Context, string) (appreg.State, error) { return h.DB.domains.Apps, nil }), time.Now)
	if e != nil {
		return e
	}
	grantVerifier, e := jose.NewVerifier(jose.VerifierConfig{Issuer: keys.issuer, AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmRS256}, Keys: keys, MaxTokenTTL: time.Hour, StatusValidator: status})
	if e != nil {
		return e
	}
	clientVerifier := appreg.AppGrantClientVerifierFunc(func(ctx context.Context, c core.ClientCredential) (appreg.AppGrantClientEvidence, error) {
		if c.ClientID != "gateway" || c.Type != "client_secret_basic" || !equal(c.Value, "gateway-password") {
			return appreg.AppGrantClientEvidence{}, core.ErrInvalidClientCredentials
		}
		return appreg.AppGrantClientEvidence{ClientID: "gateway", ConsumerTenantID: "acme", ConsumerAppID: "gateway-app", Method: c.Type, VerificationID: random(), VerifiedAt: time.Now().UTC().Truncate(time.Second), Assurance: 2}, nil
	})
	service, e := appreg.NewAppGrantTokenService(clientVerifier, issuer, time.Hour, time.Now)
	if e != nil {
		return e
	}
	h.mux.HandleFunc("POST /access/app-grant/token", func(w http.ResponseWriter, r *http.Request) {
		id, secret, ok := r.BasicAuth()
		if !ok {
			oauthError(w, 401, "invalid_client")
			return
		}
		if r.ParseForm() != nil {
			oauthError(w, 400, "invalid_request")
			return
		}
		h.DB.mu.Lock()
		defer h.DB.mu.Unlock()
		issued, e := service.Exchange(r.Context(), h.DB.domains.Apps, appreg.AppGrantAccessTokenRequest{GrantID: r.PostForm.Get("grant_id"), ProviderTenantID: "provider", ProviderAppID: "orders-provider", ConsumerTenantID: "acme", ConsumerAppID: "gateway-app", Credential: core.ClientCredential{ClientID: id, Type: "client_secret_basic", Value: secret}, Audience: "orders-api", Permissions: strings.Fields(r.PostForm.Get("scope")), TTL: 5 * time.Minute})
		if e != nil {
			oauthError(w, 403, "grant_denied")
			return
		}
		writeJSON(w, 200, map[string]string{"access_token": issued.Value})
	})
	h.mux.HandleFunc("GET /access/provider/orders", func(w http.ResponseWriter, r *http.Request) {
		h.DB.mu.Lock()
		defer h.DB.mu.Unlock()
		raw, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		i, e := grantVerifier.VerifyToken(r.Context(), raw, "orders-api")
		if e != nil || i.AppGrantID == "" {
			oauthError(w, 401, "invalid_token")
			return
		}
		writeJSON(w, 200, map[string]string{"subject": i.Subject.ID, "grant": i.AppGrantID})
	})
	validator, e := delegation.NewValidator(delegation.StateProviderFunc(func(context.Context, string) (delegation.State, error) { return h.DB.domains.Delegation, nil }), time.Now)
	if e != nil {
		return e
	}
	ttl := 10 * time.Minute
	exchange, e := core.NewTokenExchangeService(plain, issuer, validator, lifetime.Policy{AccessTokenTTL: &ttl})
	if e != nil {
		return e
	}
	h.admin("POST /admin/access/source-token", func(r *http.Request) (any, []any, error) {
		// Admin-operated source login is a test fixture, not an unauthenticated
		// arbitrary subject issuance endpoint. User identity is fixed server-side.
		tok, e := issuer.IssueToken(r.Context(), core.TokenIssueRequest{Identity: core.TokenIdentity{Subject: authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "acme"}, ClientID: "web", Scopes: []string{"order:read", "order:write"}, Audience: []string{"gateway"}, AuthenticatedAt: time.Now().UTC().Truncate(time.Second), AuthenticationMethods: []string{"password"}, AuthenticationAssurance: 1}, TTL: 15 * time.Minute})
		return map[string]string{"access_token": tok.Value}, nil, e
	})
	h.mux.HandleFunc("POST /access/exchange", func(w http.ResponseWriter, r *http.Request) {
		id, secret, ok := r.BasicAuth()
		if !ok || id != "gateway" || !equal(secret, "gateway-password") {
			oauthError(w, 401, "invalid_client")
			return
		}
		if r.ParseForm() != nil {
			oauthError(w, 400, "invalid_request")
			return
		}
		h.DB.mu.Lock()
		defer h.DB.mu.Unlock()
		tok, e := exchange.Exchange(r.Context(), core.TokenExchangeRequest{SubjectToken: r.PostForm.Get("subject_token"), SourceAudience: "gateway", TargetAudience: "orders-api", Actor: authn.Principal{Type: authn.PrincipalService, ID: "gateway", TenantID: "acme"}, Scopes: strings.Fields(r.PostForm.Get("scope"))})
		if e != nil {
			oauthError(w, 403, "delegation_denied")
			return
		}
		writeJSON(w, 200, map[string]any{"access_token": tok.Value, "expires_at": tok.Identity.ExpiresAt})
	})
	h.mux.HandleFunc("GET /access/orders/{project}", func(w http.ResponseWriter, r *http.Request) {
		h.DB.mu.Lock()
		defer h.DB.mu.Unlock()
		raw, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		i, e := plain.VerifyToken(r.Context(), raw, "orders-api")
		if e != nil || i.Subject.Actor == nil {
			oauthError(w, 401, "invalid_token")
			return
		}
		target := resource.Resource{Kind: "order", ID: "o1", TenantID: "acme", ProjectID: r.PathValue("project"), AppID: "orders-api"}
		if _, e = validator.EvaluateDelegationAccess(r.Context(), i.DelegationID, *i.Subject.Actor, i.Subject, "order:read", target); e != nil {
			oauthError(w, 403, "delegation_denied")
			return
		}
		writeJSON(w, 200, map[string]string{"subject": i.Subject.ID, "actor": i.Subject.Actor.ID})
	})
	h.admin("GET /admin/run-as/{id}/security", func(r *http.Request) (any, []any, error) {
		for _, s := range h.DB.domains.Delegation.Sessions {
			if s.ID == r.PathValue("id") {
				v, e := s.SecurityContextAt(time.Now(), 2)
				return v, nil, e
			}
		}
		return nil, nil, delegation.ErrDenied
	})
	return nil
}
