package server

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	sessionstate "github.com/watertreestar/authz-sdk/authn/session"
	"github.com/watertreestar/authz-sdk/mfa"
	"github.com/watertreestar/authz-sdk/recovery"
	"net/http"
	"time"
)

func (h *Host) registerMFA() {
	m := mfa.NewMachine()
	rm := recovery.NewMachine()
	secretProvider := mfa.SecretProviderFunc(func(_ context.Context, ref string) ([]byte, error) {
		v, ok := h.DB.domains.Artifacts["secret/"+ref].([]byte)
		if !ok {
			return nil, mfa.ErrInvalid
		}
		return append([]byte(nil), v...), nil
	})
	h.admin("POST /admin/mfa/totp", func(r *http.Request) (any, []any, error) {
		v, e := body[mfa.Enrollment](r)
		if e != nil {
			return nil, nil, e
		}
		secret := make([]byte, 20)
		if _, e = rand.Read(secret); e != nil {
			return nil, nil, e
		}
		v.Method = mfa.MethodTOTP
		v.SecretRef = v.ID
		n, ev, e := m.Begin(h.DB.domains.MFA, v, "alice")
		if e == nil {
			h.DB.domains.MFA = n
			h.DB.domains.Artifacts["secret/"+v.ID] = secret
		}
		return map[string]string{"id": v.ID, "secret": base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)}, events(ev), e
	})
	h.admin("POST /admin/mfa/{id}/{action}", func(r *http.Request) (any, []any, error) {
		v, e := body[struct{ Code string }](r)
		if e != nil {
			return nil, nil, e
		}
		var n mfa.State
		var ev []audit.Event
		if r.PathValue("action") == "activate" {
			n, ev, e = m.ActivateTOTP(r.Context(), h.DB.domains.MFA, r.PathValue("id"), v.Code, secretProvider, "alice")
		} else {
			n, ev, e = m.VerifyTOTP(r.Context(), h.DB.domains.MFA, r.PathValue("id"), v.Code, secretProvider)
		}
		if e == nil {
			h.DB.domains.MFA = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/recovery", func(r *http.Request) (any, []any, error) {
		v, e := body[recovery.Request](r)
		if e != nil {
			return nil, nil, e
		}
		n, ev, e := rm.Begin(h.DB.domains.Recovery, v, "alice")
		if e == nil {
			h.DB.domains.Recovery = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/recovery/{id}/factor", func(r *http.Request) (any, []any, error) {
		v, e := body[struct{ Factor string }](r)
		if e != nil {
			return nil, nil, e
		}
		n, ev, e := rm.VerifyFactor(h.DB.domains.Recovery, r.PathValue("id"), v.Factor, "verification-service")
		if e == nil {
			h.DB.domains.Recovery = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/recovery/{id}/approve", func(r *http.Request) (any, []any, error) {
		n, ev, e := rm.Approve(h.DB.domains.Recovery, r.PathValue("id"), "security-admin")
		if e == nil {
			h.DB.domains.Recovery = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/recovery/{id}/replace", func(r *http.Request) (any, []any, error) {
		n, ef, ev, e := rm.PrepareCredentialReplacement(h.DB.domains.Recovery, r.PathValue("id"), "password", "security-admin")
		if e != nil {
			return nil, nil, e
		}
		// This endpoint only prepares work. Actual password replacement is done by
		// /admin/passwords; confirmation requires its stored credential ID/version.
		h.DB.domains.Recovery = n
		return ef, events(ev), nil
	})
	h.admin("POST /admin/recovery/{id}/confirm", func(r *http.Request) (any, []any, error) {
		v, e := body[recovery.CredentialReplacementProof](r)
		if e != nil {
			return nil, nil, e
		}
		found := false
		for _, c := range h.DB.domains.Credentials.Records {
			if c.ID == v.CredentialID && c.Subject.ID == v.AccountID && c.Subject.TenantID == v.TenantID {
				found = true
			}
		}
		if !found {
			return nil, nil, recovery.ErrProofRequired
		}
		v.CompletedAt = time.Now()
		n, ef, ev, e := rm.ConfirmCredentialReplacement(h.DB.domains.Recovery, r.PathValue("id"), v, "security-admin")
		if e == nil {
			var sessions sessionstate.State
			var sessionEvents []audit.Event
			var err error
			matched := false
			for _, s := range h.DB.domains.Sessions.Records {
				if s.TenantID == v.TenantID && s.Principal.ID == v.AccountID && s.Status == sessionstate.StatusActive {
					matched = true
				}
			}
			sessions = h.DB.domains.Sessions
			if matched {
				sessions, sessionEvents, err = sessionstate.NewMachine(time.Now).RevokeSubject(h.DB.domains.Sessions, v.TenantID, authn.Principal{Type: authn.PrincipalUser, ID: v.AccountID, TenantID: v.TenantID}, "", "recovery")
			}
			if err != nil {
				return nil, nil, err
			}
			h.DB.domains.Sessions = sessions
			h.DB.domains.Events = append(h.DB.domains.Events, events(sessionEvents)...)
			h.DB.domains.Recovery = n
		}
		return ef, events(ev), e
	})
}
