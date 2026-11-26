package server

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/jose"
	"github.com/watertreestar/authz-sdk/keyring"
	"net/http"
	"time"
)

// Isolated development key profiles support a bounded virtual clock. Only the
// authenticated admin can advance it; ordinary production token clocks are not
// affected. This avoids sleeping for key retention windows in black-box tests.
type keyProfile struct {
	now       time.Time
	algorithm keyring.Algorithm
	state     keyring.State
	signers   map[string]crypto.Signer
	issuer    string
}

func (p *keyProfile) ActiveSigningKey(context.Context, string) (keyring.Key, crypto.Signer, error) {
	for _, k := range p.state.Keys {
		if k.Status == keyring.StatusActive {
			return k, p.signers[k.ID], nil
		}
	}
	return keyring.Key{}, nil, jose.ErrKeyUnavailable
}
func (p *keyProfile) ResolveVerificationKey(_ context.Context, issuer, id, alg string) (keyring.Key, crypto.PublicKey, error) {
	k, ok := p.state.Find(issuer, id)
	if !ok || string(k.Algorithm) != alg {
		return keyring.Key{}, nil, jose.ErrKeyUnavailable
	}
	return k, p.signers[id].Public(), nil
}
func (h *Host) registerKeyProfiles() {
	profiles := map[string]*keyProfile{}
	h.admin("POST /admin/key-profiles/{id}", func(r *http.Request) (any, []any, error) {
		v, e := body[struct{ Algorithm keyring.Algorithm }](r)
		if e != nil {
			return nil, nil, e
		}
		if v.Algorithm != keyring.AlgorithmEdDSA && v.Algorithm != keyring.AlgorithmRS256 {
			return nil, nil, jose.ErrUnsupportedAlgorithm
		}
		id := r.PathValue("id")
		if profiles[id] != nil {
			return nil, nil, jose.ErrInvalidClaims
		}
		profiles[id] = &keyProfile{now: time.Now().UTC().Truncate(time.Second), algorithm: v.Algorithm, signers: map[string]crypto.Signer{}, issuer: h.issuerURL + "/key-profiles/" + id}
		return map[string]string{"id": id}, nil, nil
	})
	h.admin("POST /admin/key-profiles/{id}/rotate", func(r *http.Request) (any, []any, error) {
		p := profiles[r.PathValue("id")]
		if p == nil {
			return nil, nil, jose.ErrKeyUnavailable
		}
		var signer crypto.Signer
		var e error
		if p.algorithm == keyring.AlgorithmEdDSA {
			_, signer, e = ed25519.GenerateKey(rand.Reader)
		} else {
			signer, e = rsa.GenerateKey(rand.Reader, 2048)
		}
		if e != nil {
			return nil, nil, e
		}
		id := random()
		k := keyring.Key{ID: id, Issuer: p.issuer, Algorithm: p.algorithm, NotBefore: p.now.Add(-time.Second), SignUntil: p.now.Add(time.Minute), VerifyUntil: p.now.Add(2 * time.Minute)}
		m := keyring.NewMachine(keyring.WithClock(func() time.Time { return p.now }))
		n, ev, e := m.Rotate(p.state, k, "admin")
		if e == nil {
			p.state = n
			p.signers[id] = signer
		}
		return map[string]string{"kid": id}, events(ev), e
	})
	h.admin("POST /admin/key-profiles/{id}/token", func(r *http.Request) (any, []any, error) {
		p := profiles[r.PathValue("id")]
		if p == nil {
			return nil, nil, jose.ErrKeyUnavailable
		}
		issuer, e := jose.NewIssuer(jose.IssuerConfig{Issuer: p.issuer, Algorithm: p.algorithm, Keys: p, MaxTokenTTL: 3 * time.Minute, Clock: func() time.Time { return p.now }})
		if e != nil {
			return nil, nil, e
		}
		tok, e := issuer.IssueToken(r.Context(), core.TokenIssueRequest{Identity: core.TokenIdentity{Subject: authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "acme"}, Scopes: []string{"report:read"}, Audience: []string{"reports-api"}, AuthenticatedAt: p.now, AuthenticationMethods: []string{"password"}, AuthenticationAssurance: 1}, TTL: 90 * time.Second})
		return map[string]string{"token": tok.Value}, nil, e
	})
	h.admin("POST /admin/key-profiles/{id}/verify", func(r *http.Request) (any, []any, error) {
		v, e := body[struct{ Token string }](r)
		if e != nil {
			return nil, nil, e
		}
		p := profiles[r.PathValue("id")]
		if p == nil {
			return nil, nil, jose.ErrKeyUnavailable
		}
		verifier, e := jose.NewVerifier(jose.VerifierConfig{Issuer: p.issuer, AllowedAlgorithms: []keyring.Algorithm{p.algorithm}, Keys: p, MaxTokenTTL: 3 * time.Minute, Clock: func() time.Time { return p.now }})
		if e != nil {
			return nil, nil, e
		}
		i, e := verifier.VerifyToken(r.Context(), v.Token, "reports-api")
		return map[string]string{"subject": i.Subject.ID}, nil, e
	})
	h.admin("POST /admin/key-profiles/{id}/advance", func(r *http.Request) (any, []any, error) {
		v, e := body[struct{ Seconds int }](r)
		if e != nil {
			return nil, nil, e
		}
		p := profiles[r.PathValue("id")]
		if p == nil || v.Seconds < 0 || v.Seconds > 3600 {
			return nil, nil, jose.ErrInvalidClaims
		}
		p.now = p.now.Add(time.Duration(v.Seconds) * time.Second)
		return map[string]any{"now": p.now}, nil, nil
	})
	h.admin("POST /admin/key-profiles/{id}/revoke/{kid}", func(r *http.Request) (any, []any, error) {
		p := profiles[r.PathValue("id")]
		if p == nil {
			return nil, nil, jose.ErrKeyUnavailable
		}
		n, ev, e := keyring.NewMachine(keyring.WithClock(func() time.Time { return p.now })).Revoke(p.state, p.issuer, r.PathValue("kid"), "admin")
		if e == nil {
			p.state = n
		}
		return map[string]bool{"revoked": e == nil}, events(ev), e
	})
}
