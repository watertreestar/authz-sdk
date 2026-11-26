package server

import (
	"github.com/watertreestar/authz-sdk/credential/refresh"
	"github.com/watertreestar/authz-sdk/oidc"
	"net/http"
	"time"
)

func (h *Host) registerRefresh() {
	m, _ := refresh.NewMachine(refresh.Config{Keys: digestKeys{}, MaxFamilyTTL: 24 * time.Hour})
	h.admin("POST /admin/refresh-families", func(r *http.Request) (any, []any, error) {
		v, e := body[refresh.IssueRequest](r)
		if e != nil {
			return nil, nil, e
		}
		v.TTL = time.Hour
		tr, e := m.Issue(r.Context(), h.DB.domains.Refresh, v)
		if e == nil {
			h.DB.domains.Refresh = tr.State
		}
		return map[string]any{"token": tr.Plaintext, "version": tr.State.Version}, events(tr.Events), e
	})
	h.admin("POST /admin/refresh-families/rotate", func(r *http.Request) (any, []any, error) {
		v, e := body[struct {
			Token           string
			ExpectedVersion uint64
		}](r)
		if e != nil {
			return nil, nil, e
		}
		if v.ExpectedVersion != h.DB.domains.Refresh.Version {
			return nil, nil, oidc.ErrStateConflict
		}
		tr, e := m.Rotate(r.Context(), h.DB.domains.Refresh, v.Token, "client")
		if e == nil {
			h.DB.domains.Refresh = tr.State
		}
		return map[string]any{"token": tr.Plaintext, "outcome": tr.Outcome, "version": tr.State.Version}, events(tr.Events), e
	})
}
