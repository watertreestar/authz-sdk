package server

import (
	"context"
	"github.com/watertreestar/authz-sdk/middleware/httpauth"
	"github.com/watertreestar/authz-sdk/risk"
	"net/http"
	"time"
)

func (h *Host) registerSecurity() {
	h.admin("POST /admin/risk/evaluate", func(r *http.Request) (any, []any, error) {
		v, e := body[risk.Signals](r)
		if e != nil {
			return nil, nil, e
		}
		d, e := risk.Evaluate(v, risk.DefaultPolicy())
		return d, []any{d.AuditEvent(v, "risk-engine", time.Now())}, e
	})
	h.admin("POST /admin/faults/commit", func(r *http.Request) (any, []any, error) {
		h.DB.FailNextCommit = true
		return map[string]bool{"armed": true}, nil, nil
	})
	h.mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	h.mux.Handle("POST /api/change", httpauth.CSRF(httpauth.CSRFConfig{SessionCookieName: "example_session", AllowedOrigins: []string{h.issuerURL}, Verifier: httpauth.CSRFTokenVerifierFunc(func(ctx context.Context, sid, token string) error {
		h.DB.mu.Lock()
		defer h.DB.mu.Unlock()
		s, ok := h.DB.sessions[sid]
		if !ok || !s.binding.Active || !equal(token, "demo-csrf-"+sid) {
			return httpauth.ErrCSRFRejected
		}
		return nil
	})})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })))
}
