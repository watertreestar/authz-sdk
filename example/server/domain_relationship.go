package server

import (
	"github.com/watertreestar/authz-sdk/relationship"
	"github.com/watertreestar/authz-sdk/resource"
	"net/http"
)

func (h *Host) registerRelationship() {
	m := relationship.NewMachine(nil)
	h.admin("POST /admin/relationship/schema", func(r *http.Request) (any, []any, error) {
		v, e := body[relationship.Schema](r)
		if e != nil {
			return nil, nil, e
		}
		if e = v.Validate(); e == nil {
			h.DB.domains.Schema = v
		}
		return v, nil, e
	})
	h.admin("POST /admin/relationship/tuples", func(r *http.Request) (any, []any, error) {
		v, e := body[relationship.Tuple](r)
		if e != nil {
			return nil, nil, e
		}
		n, ev, e := m.AddTuple(h.DB.domains.Relationship, h.DB.domains.Schema, v, "admin")
		if e == nil {
			h.DB.domains.Relationship = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/relationship/check", func(r *http.Request) (any, []any, error) {
		v, e := body[relationship.CheckRequest](r)
		if e != nil {
			return nil, nil, e
		}
		snapshot, e := m.Snapshot(h.DB.domains.Relationship, h.DB.domains.Schema, 8)
		if e != nil {
			return nil, nil, e
		}
		d, e := snapshot.Check(r.Context(), v)
		return d, nil, e
	})
	h.admin("POST /admin/resources/match", func(r *http.Request) (any, []any, error) {
		v, e := body[struct {
			Selector resource.Selector
			Resource resource.Resource
		}](r)
		if e != nil {
			return nil, nil, e
		}
		ok, e := v.Selector.Match(v.Resource)
		return map[string]bool{"allowed": ok}, nil, e
	})
}
