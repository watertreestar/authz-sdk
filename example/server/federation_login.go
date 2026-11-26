package server

import (
	"context"
	"net/http"
	"time"

	"github.com/watertreestar/authz-sdk/authn"
	sessionstate "github.com/watertreestar/authz-sdk/authn/session"
	"github.com/watertreestar/authz-sdk/challenge"
	"github.com/watertreestar/authz-sdk/federation"
	"github.com/watertreestar/authz-sdk/federation/oidcclient"
)

const federationCookie = "__Host-federation_session"
const attemptCookie = "__Host-oidc_attempt"

type externalAttempt struct {
	attempt oidcclient.Attempt
	expires time.Time
}

// ConfigureExternalOIDC must be called before serving. Configuration is trusted
// deployment input, not a dynamically supplied browser issuer. This example
// supports one external provider and JIT provisioning of new local accounts.
func (h *Host) ConfigureExternalOIDC(ctx context.Context, cfg oidcclient.Config) error {
	client, err := oidcclient.New(ctx, cfg)
	if err != nil {
		return err
	}
	provider := federation.Provider{ID: "external-oidc", TenantID: demoTenant, AppID: "example-app", Kind: federation.ProviderOIDC, Issuer: cfg.Issuer, Enabled: true, ProvisioningMode: federation.ProvisioningJIT, LinkPolicy: federation.LinkStrict, ClaimMapping: federation.ClaimMapping{Subject: "sub", Email: "email", DisplayName: "name"}, OIDC: &federation.OIDCTrust{ClientID: cfg.ClientID, ExpectedAudiences: []string{cfg.ClientID}, RedirectURI: cfg.RedirectURI, AllowedAlgorithms: cfg.AllowedAlgorithms}}
	if len(provider.OIDC.AllowedAlgorithms) == 0 {
		provider.OIDC.AllowedAlgorithms = []string{"RS256"}
	}
	next, ev, err := federation.NewMachine().RegisterProvider(h.DB.domains.Federation, provider, "bootstrap")
	if err != nil {
		return err
	}
	h.DB.domains.Federation = next
	h.DB.domains.Events = append(h.DB.domains.Events, events(ev)...)
	h.externalOIDC, h.externalProviderID = client, provider.ID
	h.externalAttempts = map[string]externalAttempt{}
	return nil
}

func (h *Host) registerExternalOIDC() {
	h.mux.HandleFunc("GET /federation/oidc/login", h.externalLogin)
	h.mux.HandleFunc("GET /federation/oidc/callback", h.externalCallback)
	h.mux.HandleFunc("GET /federation/session", h.externalSession)
	h.mux.HandleFunc("POST /federation/logout", h.externalLogout)
}

func setFederationCookie(w http.ResponseWriter, name, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: age})
}

func (h *Host) externalLogin(w http.ResponseWriter, r *http.Request) {
	if h.externalOIDC == nil {
		oauthError(w, 503, "provider_not_configured")
		return
	}
	target, attempt := h.externalOIDC.Begin()
	browser := random()
	h.DB.mu.Lock()
	now := time.Now()
	for key, pending := range h.externalAttempts {
		if !now.Before(pending.expires) {
			delete(h.externalAttempts, key)
		}
	}
	h.externalAttempts[browser] = externalAttempt{attempt: attempt, expires: now.Add(5 * time.Minute)}
	h.DB.mu.Unlock()
	setFederationCookie(w, attemptCookie, browser, 300)
	http.Redirect(w, r, target, http.StatusFound)
}

func (h *Host) externalCallback(w http.ResponseWriter, r *http.Request) {
	if h.externalOIDC == nil {
		oauthError(w, 503, "provider_not_configured")
		return
	}
	browser, err := r.Cookie(attemptCookie)
	if err != nil {
		oauthError(w, 400, "invalid_attempt")
		return
	}
	// Consume the browser-bound attempt before network I/O. Failed exchanges
	// require a fresh login; callback replay can never issue another session.
	h.DB.mu.Lock()
	pending, ok := h.externalAttempts[browser.Value]
	delete(h.externalAttempts, browser.Value)
	h.DB.mu.Unlock()
	setFederationCookie(w, attemptCookie, "", -1)
	query := r.URL.Query()
	if !ok || !time.Now().Before(pending.expires) || len(query["state"]) != 1 || len(query["code"]) != 1 || query.Get("error") != "" {
		oauthError(w, 400, "invalid_attempt")
		return
	}
	id, err := h.externalOIDC.Exchange(r.Context(), pending.attempt, query.Get("state"), query.Get("code"))
	if err != nil {
		oauthError(w, 401, "invalid_identity")
		return
	}
	now := time.Now().UTC()
	proofID := random()
	proof, err := h.challenges.ConsumeChallenge(r.Context(), challenge.Ticket{Purpose: challenge.PurposeOIDCNonce, TenantID: demoTenant, BindingID: h.externalProviderID, ChallengeID: proofID, ExpiresAt: now.Add(time.Minute)})
	if err != nil {
		oauthError(w, 401, "invalid_identity")
		return
	}
	assertion := federation.ValidatedAssertion{ProviderID: h.externalProviderID, Issuer: id.Issuer, Audiences: id.Audiences, Algorithm: id.Algorithm, Nonce: pending.attempt.Nonce, ReplayID: proofID, VerificationID: proofID, SignatureVerified: true, ReplayVerified: true, EmailVerified: id.EmailVerified, Claims: id.Claims, AuthenticatedAt: id.AuthenticatedAt, VerifiedAt: id.VerifiedAt, ChallengeProof: proof}
	h.DB.mu.Lock()
	defer h.DB.mu.Unlock()
	fm := federation.NewMachine()
	next, req, _, ev, err := fm.BeginProvisioning(h.DB.domains.Federation, federation.BeginInput{RequestID: random(), IdentityID: random(), BindingID: random(), ProviderID: h.externalProviderID, Assertion: assertion, ExpiresAt: now.Add(time.Minute)}, "oidc-login")
	if err != nil {
		oauthError(w, 403, "identity_denied")
		return
	}
	account := req.AccountID
	if account == "" {
		account = "federated-" + random()
		nextState, completion, completeErr := fm.CompleteProvisioning(next, req.ID, account, "oidc-login")
		if completeErr != nil {
			oauthError(w, 403, "identity_denied")
			return
		}
		next = nextState
		// Both sets of audit events are committed below with the session.
		ev = append(ev, completion...)
	}
	sid := random()
	sessions, sev, err := sessionstate.NewMachine(time.Now).Create(h.DB.domains.Sessions, sessionstate.Record{ID: sid, Principal: authn.Principal{Type: authn.PrincipalUser, ID: account, TenantID: demoTenant}, TenantID: demoTenant, AppID: "example-app", Kind: "browser", AuthenticatedAt: id.AuthenticatedAt, ExpiresAt: now.Add(time.Hour), Scopes: []string{"session:read"}, Audience: []string{"federation-example"}, Evidence: []authn.AuthenticationEvidence{{Method: authn.MethodOIDC, Provider: h.externalProviderID, VerificationID: proofID, Assurance: 1, AuthenticatedAt: id.AuthenticatedAt}}}, account)
	if err != nil {
		oauthError(w, 500, "server_error")
		return
	}
	if h.DB.fail() {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	h.DB.domains.Federation, h.DB.domains.Sessions = next, sessions
	h.DB.domains.Events = append(h.DB.domains.Events, events(ev)...)
	h.DB.domains.Events = append(h.DB.domains.Events, events(sev)...)
	setFederationCookie(w, federationCookie, sid, 3600)
	http.Redirect(w, r, "/federation/session", http.StatusSeeOther)
}

func (h *Host) externalSession(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(federationCookie)
	if err != nil {
		oauthError(w, 401, "session_required")
		return
	}
	h.DB.mu.Lock()
	defer h.DB.mu.Unlock()
	a, err := authn.NewSessionAuthenticator(sessionstate.SnapshotStore{State: h.DB.domains.Sessions})
	if err != nil {
		oauthError(w, 500, "server_error")
		return
	}
	result := a.Authenticate(r.Context(), authn.AuthRequest{TenantID: demoTenant, AppID: "example-app", ExpectedAudience: "federation-example", Credentials: []authn.Credential{{Kind: authn.CredentialSession, Value: cookie.Value}}})
	if result.Status != authn.AuthAuthenticated {
		oauthError(w, 401, "invalid_session")
		return
	}
	active := false
	for _, identity := range h.DB.domains.Federation.Identities {
		if identity.AccountID == result.SecurityContext.Principal.ID && identity.ProviderID == h.externalProviderID && identity.Status == federation.IdentityActive {
			active = true
		}
	}
	if !active {
		oauthError(w, 401, "identity_disabled")
		return
	}
	writeJSON(w, 200, result.SecurityContext.Principal)
}

func (h *Host) externalLogout(w http.ResponseWriter, r *http.Request) {
	// This is local logout, not an upstream end_session or SSO logout protocol.
	if r.Header.Get("Origin") != h.issuerURL {
		oauthError(w, 403, "invalid_origin")
		return
	}
	cookie, err := r.Cookie(federationCookie)
	if err != nil {
		oauthError(w, 401, "session_required")
		return
	}
	h.DB.mu.Lock()
	defer h.DB.mu.Unlock()
	next, ev, err := sessionstate.NewMachine(time.Now).Revoke(h.DB.domains.Sessions, cookie.Value, "local-logout")
	if err != nil {
		oauthError(w, 401, "invalid_session")
		return
	}
	if h.DB.fail() {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	h.DB.domains.Sessions = next
	h.DB.domains.Events = append(h.DB.domains.Events, events(ev)...)
	setFederationCookie(w, federationCookie, "", -1)
	w.WriteHeader(http.StatusNoContent)
}
