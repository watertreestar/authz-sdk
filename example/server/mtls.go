package server

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/middleware/httpauth"
	"net/http"
	"sync"
	"time"
)

type certificateRegistry struct {
	mu           sync.Mutex
	fingerprints map[string]bool
}

func (c *certificateRegistry) VerifyMTLS(_ context.Context, fp string, attrs map[string]string) (authn.MTLSIdentity, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.fingerprints[fp] {
		return authn.MTLSIdentity{}, authn.ErrInvalidCredentials
	}
	return authn.MTLSIdentity{Principal: authn.Principal{Type: authn.PrincipalService, ID: "mtls-worker", TenantID: "acme"}, CredentialID: fp, AuthenticatedAt: time.Now(), Assurance: 3}, nil
}

type conflictBearer struct{}

func (conflictBearer) VerifyBearer(_ context.Context, raw, aud string) (authn.BearerIdentity, error) {
	if raw != "demo-conflicting-user" {
		return authn.BearerIdentity{}, authn.ErrInvalidCredentials
	}
	return authn.BearerIdentity{Principal: authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "acme"}, Scopes: []string{"jobs:run"}, Audience: []string{aud}, ExpiresAt: time.Now().Add(time.Hour), AuthenticatedAt: time.Now(), Methods: []authn.AuthMethod{authn.MethodPassword}, Assurance: 1}, nil
}
func (h *Host) registerMTLS() error {
	registry := &certificateRegistry{fingerprints: map[string]bool{}}
	h.admin("POST /admin/certificates", func(r *http.Request) (any, []any, error) {
		v, e := body[struct {
			Certificate []byte
			Enabled     bool
		}](r)
		if e != nil {
			return nil, nil, e
		}
		cert, e := x509.ParseCertificate(v.Certificate)
		if e != nil {
			return nil, nil, e
		}
		fp := sha256.Sum256(cert.Raw)
		id := hex.EncodeToString(fp[:])
		registry.mu.Lock()
		registry.fingerprints[id] = v.Enabled
		registry.mu.Unlock()
		return map[string]string{"fingerprint": id}, nil, nil
	})
	mtls, e := authn.NewMTLSAuthenticator(registry)
	if e != nil {
		return e
	}
	bearer, e := authn.NewBearerAuthenticator(conflictBearer{})
	if e != nil {
		return e
	}
	manager, e := authn.NewManager(authn.ModeAny, mtls, bearer)
	if e != nil {
		return e
	}
	h.mux.Handle("GET /mtls/jobs", httpauth.Authentication(manager, httpauth.RequestConfig{TenantID: "acme", ExpectedAudience: "jobs-api", ExtractVerifiedClientCertificate: true})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, ok := httpauth.SecurityContextFromContext(r.Context())
		if !ok || s.Principal.Type != authn.PrincipalService {
			oauthError(w, 401, "certificate_required")
			return
		}
		writeJSON(w, 200, map[string]string{"subject": s.Principal.ID})
	})))
	return nil
}
