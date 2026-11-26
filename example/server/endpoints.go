package server

import (
	"context"
	"crypto"
	"errors"
	"github.com/watertreestar/authz-sdk/keyring"
	"net/http"
	"strings"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/jose"
	"github.com/watertreestar/authz-sdk/logout"
	"github.com/watertreestar/authz-sdk/oauthflow"
	"github.com/watertreestar/authz-sdk/oidc"
)

func (h *Host) token(w http.ResponseWriter, r *http.Request) {
	if _, ok := authenticate(w, r); !ok {
		return
	}
	if r.ParseForm() != nil || r.PostForm.Get("grant_type") != "authorization_code" {
		oauthError(w, 400, "unsupported_grant_type")
		return
	}
	h.DB.mu.Lock()
	defer h.DB.mu.Unlock()
	_, secret, _ := r.BasicAuth()
	next, intent, _, err := h.machine.ExchangeAuthorizationCodeWithVerifier(r.Context(), h.DB.oauth, oauthflow.CodeExchangeRequest{ExpectedStateVersion: h.DB.oauth.Version, TenantID: demoTenant, ClientID: ClientID, RedirectURI: r.PostForm.Get("redirect_uri"), Code: r.PostForm.Get("code"), CodeVerifier: r.PostForm.Get("code_verifier")}, oauthflow.ClientAuthenticationInput{Method: oauthflow.AuthMethodClientSecretBasic, Credential: secret}, clientAuthentication{}, ClientID)
	if err != nil {
		oauthError(w, 400, "invalid_grant")
		return
	}
	sid := h.DB.codes[intent.AuthorizationID]
	s, ok := h.DB.sessions[sid]
	now := time.Now().UTC()
	if !ok || !s.binding.Active || !now.Before(s.binding.ExpiresAt) {
		oauthError(w, 400, "invalid_grant")
		return
	}
	identity, err := oauthflow.AccessTokenIdentity(intent, "example-app", now.Add(5*time.Minute))
	if err != nil {
		oauthError(w, 500, "server_error")
		return
	}
	access, err := h.issuer.IssueToken(r.Context(), core.TokenIssueRequest{Identity: identity, TTL: 5 * time.Minute})
	if err != nil {
		oauthError(w, 500, "server_error")
		return
	}
	claims, err := oidc.IDTokenFromIntent(h.issuerURL, intent, sid, "urn:example:password")
	if err != nil {
		oauthError(w, 500, "server_error")
		return
	}
	id, err := h.issuer.IssueIDToken(r.Context(), claims, 5*time.Minute)
	if err != nil {
		oauthError(w, 500, "server_error")
		return
	}
	tokens, err := oidc.TrackToken(h.DB.tokens, oidc.TokenRecord{ID: access.Identity.TokenID, Issuer: h.issuerURL, TenantID: demoTenant, ClientID: ClientID, AccountID: intent.SubjectID, Subject: claims.Subject, SessionID: sid, Kind: oidc.AccessToken, Scopes: intent.Scopes, Audience: intent.Audiences, IssuedAt: access.Identity.IssuedAt, NotBefore: access.Identity.NotBefore, ExpiresAt: access.Identity.ExpiresAt}, access.Value)
	if err != nil {
		oauthError(w, 500, "server_error")
		return
	}
	// One in-memory transaction publishes all snapshots or none. Signing can
	// happen before commit, but no plaintext is sent unless commit succeeds.
	if h.DB.fail() {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	h.DB.oauth, h.DB.tokens = next, tokens
	delete(h.DB.codes, intent.AuthorizationID)
	writeJSON(w, 200, map[string]any{"access_token": access.Value, "id_token": id, "token_type": "Bearer", "expires_in": 300, "scope": strings.Join(intent.Scopes, " ")})
}
func (h *Host) userinfo(w http.ResponseWriter, r *http.Request) {
	value, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || value == "" {
		oauthError(w, 401, "invalid_token")
		return
	}
	info, err := (oidc.UserInfoService{Issuer: h.issuerURL, Audience: "userinfo", Verifier: h.verifier, Source: profile{}}).Get(r.Context(), value)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		oauthError(w, 401, "invalid_token")
		return
	}
	writeJSON(w, 200, info)
}
func (h *Host) revoke(w http.ResponseWriter, r *http.Request) {
	caller, ok := authenticate(w, r)
	if !ok {
		return
	}
	if r.ParseForm() != nil {
		oauthError(w, 400, "invalid_request")
		return
	}
	err := (oidc.TokenService{Backend: h.backend}).Revoke(r.Context(), caller, r.PostForm.Get("token"), r.PostForm.Get("token_type_hint"))
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	w.WriteHeader(200)
}
func (h *Host) introspect(w http.ResponseWriter, r *http.Request) {
	caller, ok := authenticate(w, r)
	if !ok {
		return
	}
	if r.ParseForm() != nil {
		oauthError(w, 400, "invalid_request")
		return
	}
	info, err := (oidc.TokenService{Backend: h.backend}).Introspect(r.Context(), caller, r.PostForm.Get("token"), r.PostForm.Get("token_type_hint"))
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	writeJSON(w, 200, info)
}

// Bound session lookups and logout commits share the same database transaction.
type logoutTransaction struct{ h *Host }

func (x logoutTransaction) LoadSessionBinding(_ context.Context, issuer, sid string) (oidc.SessionBinding, error) {
	s, ok := x.h.DB.sessions[sid]
	if !ok || s.binding.Issuer != issuer {
		return oidc.SessionBinding{}, oidc.ErrDenied
	}
	return s.binding, nil
}
func (x logoutTransaction) CommitLogout(_ context.Context, p logout.Result) error {
	if x.h.DB.fail() {
		return errors.New("injected logout failure")
	}
	next, err := oidc.ApplyTokenLogout(x.h.DB.tokens, p)
	if err != nil {
		return err
	}
	var ids []string
	for _, e := range p.Effects {
		if e.Type == logout.EffectRevokeSession {
			s, ok := x.h.DB.sessions[e.SessionID]
			if !ok || !s.binding.Active || s.binding.TenantID != e.TenantID || s.binding.AccountID != e.AccountID {
				return oidc.ErrDenied
			}
			ids = append(ids, e.SessionID)
		}
	}
	if len(ids) == 0 {
		return oidc.ErrDenied
	}
	x.h.DB.tokens = next
	for _, sid := range ids {
		s := x.h.DB.sessions[sid]
		s.binding.Active = false
		x.h.DB.sessions[sid] = s
	}
	return nil
}
func (h *Host) logout(w http.ResponseWriter, r *http.Request) {
	if r.ParseForm() != nil {
		oauthError(w, 400, "invalid_request")
		return
	}
	cookie, err := r.Cookie("example_session")
	if err != nil {
		oauthError(w, 401, "login_required")
		return
	}
	h.DB.mu.Lock()
	defer h.DB.mu.Unlock()
	s, ok := h.DB.sessions[cookie.Value]
	if !ok || !s.binding.Active {
		oauthError(w, 401, "login_required")
		return
	}
	// Bind the hint to the browser's session as well as SDK sid/sub validation.
	tx := logoutTransaction{h: h}
	hints := oidc.BoundLogoutHintVerifier{Verifier: h.verifier, Sessions: tx, Issuer: h.issuerURL, ClientID: ClientID, Nonce: s.nonce}
	hint, err := hints.VerifyLogoutHint(r.Context(), r.PostForm.Get("id_token_hint"))
	if err != nil || hint.SessionID != cookie.Value {
		oauthError(w, 400, "invalid_request")
		return
	}
	service := oidc.LogoutService{Hints: hints, Planner: logout.NewPlanner()}
	redirect, err := service.Complete(r.Context(), oidc.LogoutClient{ClientID: ClientID, TenantID: demoTenant, PostLogoutRedirectURIs: []string{PostLogoutURI}}, oidc.LogoutRequest{IDTokenHint: r.PostForm.Get("id_token_hint"), ClientID: r.PostForm.Get("client_id"), PostLogoutRedirectURI: r.PostForm.Get("post_logout_redirect_uri"), State: r.PostForm.Get("state")}, tx)
	if err != nil {
		if errors.Is(err, oidc.ErrDenied) || errors.Is(err, oidc.ErrInvalid) {
			oauthError(w, 400, "invalid_request")
		} else {
			oauthError(w, 503, "temporarily_unavailable")
		}
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "example_session", Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	if redirect != "" {
		http.Redirect(w, r, redirect, 303)
		return
	}
	w.WriteHeader(204)
}

// PublicKeysResolver is useful to example clients that fetched the advertised
// JWKS over TLS. Verification metadata is pinned to this issuer and bounded.
type PublicKeysResolver struct {
	Issuer string
	Set    jose.JWKS
	Now    time.Time
}

func (p PublicKeysResolver) ResolveVerificationKey(_ context.Context, issuer, id, alg string) (keyringKey keyring.Key, public crypto.PublicKey, err error) {
	if issuer != p.Issuer {
		return keyring.Key{}, nil, jose.ErrKeyUnavailable
	}
	for _, k := range p.Set.Keys {
		if k.KeyID == id && k.Algorithm == alg {
			pub, err := k.PublicKey()
			if err != nil {
				return keyring.Key{}, nil, err
			}
			return keyring.Key{ID: id, Issuer: issuer, Algorithm: keyring.Algorithm(alg), Status: keyring.StatusActive, NotBefore: p.Now.Add(-time.Hour), SignUntil: p.Now.Add(time.Hour), VerifyUntil: p.Now.Add(2 * time.Hour)}, pub, nil
		}
	}
	return keyring.Key{}, nil, jose.ErrKeyUnavailable
}
