package server

import (
	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	authorization "github.com/watertreestar/authz-sdk/authz"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/tenant"
	"net/http"
)

// This host actually applies supported constraints to returned rows, rather
// than merely setting a constraints_applied flag. Unknown kinds fail closed.
func (h *Host) registerReportRoutes(reg *core.Registry) {
	h.mux.HandleFunc("GET /reports/{project}", func(w http.ResponseWriter, r *http.Request) {
		id, pw, ok := r.BasicAuth()
		if !ok || id != "alice" || !equal(pw, "alice-password") {
			oauthError(w, 401, "invalid_credentials")
			return
		}
		h.DB.mu.Lock()
		defer h.DB.mu.Unlock()
		evaluator, e := tenant.NewEvaluator(reg)
		if e != nil {
			oauthError(w, 500, "server_error")
			return
		}
		d, e := evaluator.Authorize(h.DB.domains.Tenant, authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "acme"}, "report:export", resource.Resource{Kind: "report", ID: "r1", TenantID: r.Header.Get("X-Tenant"), ProjectID: r.PathValue("project"), AppID: "reports-api", Attributes: map[string]any{"region": r.Header.Get("X-Region")}})
		if e != nil || !d.Allowed() {
			oauthError(w, 403, "denied")
			return
		}
		if d.RequiresEnforcement() && r.Header.Get("X-Demo-No-Applier") == "true" {
			oauthError(w, 412, "constraints_required")
			return
		}
		rows := []map[string]any{{"id": "r1", "total": 10, "secret": "hidden"}, {"id": "r2", "total": 20, "secret": "hidden"}, {"id": "r3", "total": 30, "secret": "hidden"}}
		for _, c := range d.Constraints {
			switch c.Kind {
			case authorization.ConstraintLimit:
				max, ok := c.Attributes["max"].(int)
				if !ok {
					oauthError(w, 412, "invalid_limit")
					return
				}
				if len(rows) > max {
					rows = rows[:max]
				}
			case authorization.ConstraintFieldAllow:
				fields, ok := c.Attributes["fields"].([]string)
				if !ok {
					oauthError(w, 412, "invalid_fields")
					return
				}
				for i, row := range rows {
					out := map[string]any{}
					for _, f := range fields {
						if v, ok := row[f]; ok {
							out[f] = v
						}
					}
					rows[i] = out
				}
			default:
				oauthError(w, 412, "unsupported_constraint")
				return
			}
		}
		writeJSON(w, 200, rows)
	})
}
