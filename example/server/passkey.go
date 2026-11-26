package server

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"github.com/watertreestar/authz-sdk/jose"
	"github.com/watertreestar/authz-sdk/mfa"
	"net/http"
	"net/url"
	"time"
)

// Development virtual-authenticator adapter: WebAuthn assertions bind rpIdHash,
// origin, challenge, type, flags and counter to a real Ed25519/RSA signature.
// Registration uses authenticated admin provisioning (not attestation trust).
type passkey struct {
	Key       jose.JWK
	Counter   uint32
	Challenge string
	Expires   time.Time
	Used      bool
}

func verifyPasskey(key crypto.PublicKey, input, sig []byte) bool {
	switch k := key.(type) {
	case ed25519.PublicKey:
		return ed25519.Verify(k, input, sig)
	case *rsa.PublicKey:
		d := sha256.Sum256(input)
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, d[:], sig) == nil
	}
	return false
}
func (h *Host) registerPasskey() {
	rp, _ := url.Parse(h.issuerURL)
	rpID := rp.Hostname()
	h.admin("POST /admin/passkeys", func(r *http.Request) (any, []any, error) {
		v, e := body[struct {
			ID  string
			Key jose.JWK
		}](r)
		if e != nil {
			return nil, nil, e
		}
		if _, e = v.Key.PublicKey(); e != nil {
			return nil, nil, e
		}
		m := mfa.NewMachine()
		n, ev, e := m.Begin(h.DB.domains.MFA, mfa.Enrollment{ID: v.ID, TenantID: "acme", AccountID: "alice", Method: mfa.MethodWebAuthn, RelyingParty: rpID, ChallengeID: "admin-provision"}, "admin")
		if e != nil {
			return nil, nil, e
		}
		n, ev2, e := m.ActivateWebAuthn(n, v.ID, mfa.RegistrationResult{CredentialID: v.ID, PublicKeyRef: v.ID, RelyingParty: rpID, ChallengeID: "admin-provision", UserVerified: true, Attestation: mfa.AttestationEvidence{Verified: true, Format: "admin-provisioned", TrustAnchorID: "authenticated-admin", VerificationID: random(), VerifiedAt: time.Now()}}, "admin")
		if e != nil {
			return nil, nil, e
		}
		h.DB.domains.MFA = n
		h.DB.domains.Passkeys[v.ID] = passkey{Key: v.Key}
		return map[string]string{"id": v.ID}, append(events(ev), events(ev2)...), nil
	})
	h.admin("POST /admin/passkeys/{id}/challenge", func(r *http.Request) (any, []any, error) {
		p, ok := h.DB.domains.Passkeys[r.PathValue("id")]
		if !ok {
			return nil, nil, mfa.ErrInvalid
		}
		p.Challenge = random()
		p.Expires = time.Now().Add(time.Minute)
		p.Used = false
		h.DB.domains.Passkeys[r.PathValue("id")] = p
		return map[string]string{"challenge": p.Challenge, "rpId": rpID, "origin": h.issuerURL}, nil, nil
	})
	h.admin("POST /admin/passkeys/{id}/assert", func(r *http.Request) (any, []any, error) {
		v, e := body[struct{ ClientDataJSON, AuthenticatorData, Signature string }](r)
		if e != nil {
			return nil, nil, e
		}
		id := r.PathValue("id")
		p, ok := h.DB.domains.Passkeys[id]
		if !ok || p.Used || !time.Now().Before(p.Expires) {
			return nil, nil, mfa.ErrReplay
		}
		decode := base64.RawURLEncoding.Strict().DecodeString
		client, e := decode(v.ClientDataJSON)
		if e != nil {
			return nil, nil, e
		}
		auth, e := decode(v.AuthenticatorData)
		if e != nil || len(auth) != 37 {
			return nil, nil, mfa.ErrInvalid
		}
		sig, e := decode(v.Signature)
		if e != nil {
			return nil, nil, e
		}
		var cd struct {
			Type, Challenge, Origin string
			CrossOrigin             bool
		}
		if json.Unmarshal(client, &cd) != nil || cd.Type != "webauthn.get" || cd.Origin != h.issuerURL || cd.Challenge != p.Challenge || cd.CrossOrigin {
			return nil, nil, mfa.ErrInvalid
		}
		hash := sha256.Sum256([]byte(rpID))
		if !equal(string(auth[:32]), string(hash[:])) || auth[32]&5 != 5 {
			return nil, nil, mfa.ErrInvalid
		}
		count := binary.BigEndian.Uint32(auth[33:])
		if count <= p.Counter {
			return nil, nil, mfa.ErrReplay
		}
		digest := sha256.Sum256(client)
		signed := append(append([]byte(nil), auth...), digest[:]...)
		pub, e := p.Key.PublicKey()
		if e != nil {
			return nil, nil, e
		}
		if !verifyPasskey(pub, signed, sig) {
			return nil, nil, mfa.ErrInvalid
		}
		n, ev, e := mfa.NewMachine().ApplyWebAuthnResult(h.DB.domains.MFA, id, mfa.WebAuthnResult{CredentialID: id, RelyingParty: rpID, SignCount: count, UserVerified: true}, "alice")
		if e != nil {
			return nil, nil, e
		}
		p.Counter = count
		p.Used = true
		h.DB.domains.Passkeys[id] = p
		h.DB.domains.MFA = n
		return map[string]bool{"verified": true}, events(ev), nil
	})
}
