package server

import (
	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/delegation"
	"github.com/watertreestar/authz-sdk/resource"
	"net/http"
	"time"
)

func (h *Host) registerDelegation() {
	m := delegation.NewMachine(time.Now)
	h.admin("POST /admin/delegations", func(r *http.Request) (any, []any, error) {
		v, e := body[delegation.Grant](r)
		if e != nil {
			return nil, nil, e
		}
		n, ev, e := m.RequestGrant(h.DB.domains.Delegation, v, "alice")
		if e == nil {
			h.DB.domains.Delegation = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/delegations/{id}/{action}", func(r *http.Request) (any, []any, error) {
		var n delegation.State
		var ev []audit.Event
		var e error
		switch r.PathValue("action") {
		case "approve":
			n, ev, e = m.Approve(h.DB.domains.Delegation, r.PathValue("id"), "security-admin")
		case "activate":
			n, ev, e = m.Activate(h.DB.domains.Delegation, r.PathValue("id"), "security-admin")
		default:
			n, ev, e = m.Revoke(h.DB.domains.Delegation, r.PathValue("id"), "security-admin")
		}
		if e == nil {
			h.DB.domains.Delegation = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/delegation/check", func(r *http.Request) (any, []any, error) {
		v, e := body[struct {
			ID, Audience   string
			Actor, Subject authn.Principal
			Scopes         []string
			Resource       resource.Resource
		}](r)
		if e != nil {
			return nil, nil, e
		}
		g, e := delegation.Evaluate(h.DB.domains.Delegation, v.ID, v.Actor, v.Subject, v.Audience, v.Scopes, v.Resource, time.Now())
		return g, nil, e
	})
	h.admin("POST /admin/run-as", func(r *http.Request) (any, []any, error) {
		v, e := body[struct {
			Session  delegation.RunAsSession
			Scopes   []string
			Resource resource.Resource
			Parent   delegation.ParentSessionSnapshot
		}](r)
		if e != nil {
			return nil, nil, e
		}
		n, ev, e := m.BeginRunAs(h.DB.domains.Delegation, v.Session, v.Scopes, v.Resource, "gateway", v.Parent)
		if e == nil {
			h.DB.domains.Delegation = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/run-as/end-parent/{id}", func(r *http.Request) (any, []any, error) {
		n, ev, e := m.EndRunAsByParentSession(h.DB.domains.Delegation, r.PathValue("id"), "session-service")
		if e == nil {
			h.DB.domains.Delegation = n
		}
		return n, events(ev), e
	})
}
