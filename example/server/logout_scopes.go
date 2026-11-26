package server

import (
	sessionstate "github.com/watertreestar/authz-sdk/authn/session"
	"github.com/watertreestar/authz-sdk/logout"
	"net/http"
	"time"
)

func (h *Host) registerLogoutScopes() {
	h.admin("POST /admin/logout/plan", func(r *http.Request) (any, []any, error) {
		v, e := body[logout.Request](r)
		if e != nil {
			return nil, nil, e
		}
		p, e := logout.NewPlanner().Plan(v, "session-service")
		if e != nil {
			return nil, nil, e
		}
		n := h.DB.domains.Sessions.Clone()
		m := sessionstate.NewMachine(time.Now)
		for _, effect := range p.Effects {
			switch effect.Type {
			case logout.EffectRevokeSession:
				n, _, e = m.Revoke(n, effect.SessionID, "logout")
			case logout.EffectRevokeTenantSessions, logout.EffectRevokeAllSessions:
				for _, s := range n.Records {
					if s.Principal.ID == effect.AccountID && (effect.Type == logout.EffectRevokeAllSessions || s.TenantID == effect.TenantID) && s.Status == sessionstate.StatusActive {
						n, _, e = m.Revoke(n, s.ID, "logout")
						if e != nil {
							break
						}
					}
				}
			}
			if e != nil {
				return nil, nil, e
			}
		}
		h.DB.domains.Sessions = n
		return p, events(p.AuditEvents), nil
	})
}
