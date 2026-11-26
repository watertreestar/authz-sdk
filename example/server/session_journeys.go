package server

import (
	"context"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/lifetime"
	sessionstate "github.com/watertreestar/authz-sdk/authn/session"
	"github.com/watertreestar/authz-sdk/mfa"
	"github.com/watertreestar/authz-sdk/risk"
	"net/http"
	"time"
)

type recoveryDigest struct{}

func (recoveryDigest) DigestKey(context.Context, string) ([]byte, error) {
	return []byte("example-recovery-key-with-32bytes!"), nil
}
func (h *Host) registerSessionJourneys() {
	sm := sessionstate.NewMachine(time.Now)
	h.admin("POST /admin/browser-sessions", func(r *http.Request) (any, []any, error) {
		v, e := body[struct{ ID string }](r)
		if e != nil {
			return nil, nil, e
		}
		now := time.Now()
		n, ev, e := sm.Create(h.DB.domains.Sessions, sessionstate.Record{ID: v.ID, Principal: authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "acme"}, TenantID: "acme", AppID: "console", Kind: "browser", Evidence: []authn.AuthenticationEvidence{{Method: authn.MethodSession, Assurance: 1, AuthenticatedAt: now}}, AuthenticatedAt: now, ExpiresAt: now.Add(time.Hour), Scopes: []string{"payment:approve"}, Audience: []string{"payments-api"}}, "alice")
		if e == nil {
			h.DB.domains.Sessions = n
		}
		return map[string]string{"session": v.ID}, events(ev), e
	})
	h.admin("POST /admin/browser-sessions/limit", func(r *http.Request) (any, []any, error) {
		v, e := body[struct {
			Current string
			Maximum int
		}](r)
		if e != nil {
			return nil, nil, e
		}
		rec, ok := h.DB.domains.Sessions.Find(v.Current)
		if !ok {
			return nil, nil, authn.ErrInvalidCredentials
		}
		count := 0
		for _, s := range h.DB.domains.Sessions.Records {
			if s.Status == sessionstate.StatusActive {
				count++
			}
		}
		max := v.Maximum
		sc, evalErr := authn.EvaluateSession(authn.SessionEvaluationInput{Session: authn.Session{ID: rec.ID, Principal: rec.Principal, TenantID: rec.TenantID, AppID: rec.AppID, Kind: rec.Kind, CreatedAt: rec.CreatedAt, LastSeenAt: rec.LastSeenAt, AuthenticatedAt: rec.AuthenticatedAt, ExpiresAt: rec.ExpiresAt}, Policy: lifetime.ResolvedPolicy{MaxActiveSessions: max, SessionAbsoluteTTL: 2 * time.Hour, SessionIdleTTL: time.Hour}, Now: time.Now(), ActiveSessions: &count})
		if evalErr != nil && len(sc.SessionEffects) == 0 {
			return nil, nil, evalErr
		}
		n, ev, e := sm.ApplyEffects(h.DB.domains.Sessions, sc.SessionEffects, "session-policy")
		if e == nil {
			h.DB.domains.Sessions = n
		}
		return sc.SessionEffects, events(ev), e
	})
	h.admin("POST /admin/recovery-codes", func(r *http.Request) (any, []any, error) {
		raw := random()
		key, _ := recoveryDigest{}.DigestKey(r.Context(), "")
		h.DB.domains.RecoveryCodes = mfa.RecoveryCodeSet{ID: "recovery-codes", TenantID: "acme", AccountID: "alice", Version: 1, Codes: []mfa.RecoveryCode{{ID: "one", KeyID: "digest", Digest: mfa.DigestRecoveryCode(raw, key)}}}
		return map[string]string{"code": raw}, nil, nil
	})
	h.admin("POST /admin/recovery-codes/consume", func(r *http.Request) (any, []any, error) {
		v, e := body[struct{ Code string }](r)
		if e != nil {
			return nil, nil, e
		}
		n, id, e := mfa.ConsumeRecoveryCode(r.Context(), h.DB.domains.RecoveryCodes, v.Code, recoveryDigest{}, time.Now())
		if e == nil {
			h.DB.domains.RecoveryCodes = n
		}
		return map[string]string{"used": id}, nil, e
	})
	h.mux.HandleFunc("POST /payments/approve", func(w http.ResponseWriter, r *http.Request) {
		cookie, e := r.Cookie("browser_session")
		if e != nil {
			oauthError(w, 401, "session_required")
			return
		}
		h.DB.mu.Lock()
		defer h.DB.mu.Unlock()
		a, e := authn.NewSessionAuthenticator(sessionstate.SnapshotStore{State: h.DB.domains.Sessions})
		if e != nil {
			oauthError(w, 500, "server_error")
			return
		}
		result := a.Authenticate(r.Context(), authn.AuthRequest{TenantID: "acme", AppID: "console", ExpectedAudience: "payments-api", Credentials: []authn.Credential{{Kind: authn.CredentialSession, Value: cookie.Value}}})
		if result.Status != authn.AuthAuthenticated {
			oauthError(w, 401, "invalid_session")
			return
		}
		decision, _ := risk.Evaluate(risk.Signals{TenantID: "acme", AccountID: "alice", Device: risk.Device{ID: r.Header.Get("X-Device"), Known: r.Header.Get("X-Device") != "new", Trusted: r.Header.Get("X-Device") != "new"}}, risk.DefaultPolicy())
		security := result.SecurityContext
		if decision.Effect == risk.EffectStepUp {
			secretProvider := mfa.SecretProviderFunc(func(_ context.Context, ref string) ([]byte, error) {
				s, ok := h.DB.domains.Artifacts["secret/"+ref].([]byte)
				if !ok {
					return nil, mfa.ErrInvalid
				}
				return s, nil
			})
			owned := false
			for _, enrollment := range h.DB.domains.MFA.Enrollments {
				if enrollment.ID == r.Header.Get("X-TOTP-ID") && enrollment.TenantID == security.Principal.TenantID && enrollment.AccountID == security.Principal.ID {
					owned = true
				}
			}
			if !owned {
				oauthError(w, 401, "step_up_required")
				return
			}
			next, ev, e := mfa.NewMachine().VerifyTOTP(r.Context(), h.DB.domains.MFA, r.Header.Get("X-TOTP-ID"), r.Header.Get("X-TOTP-Code"), secretProvider)
			if e != nil {
				oauthError(w, 401, "step_up_required")
				return
			}
			h.DB.domains.MFA = next
			h.DB.domains.Events = append(h.DB.domains.Events, events(ev)...)
			security.Credential.Evidence = append(security.Credential.Evidence, authn.AuthenticationEvidence{Method: authn.MethodTOTP, Assurance: 2, AuthenticatedAt: time.Now()})
			if e = authn.EvaluateStepUp(security, authn.StepUpRequirement{MinimumAssurance: 2, RequiredMethods: []authn.AuthMethod{authn.MethodSession, authn.MethodTOTP}}, time.Now()); e != nil {
				oauthError(w, 401, "step_up_required")
				return
			}
		}
		writeJSON(w, 200, map[string]string{"status": "approved"})
	})
}
