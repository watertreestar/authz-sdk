package server

import (
	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/rotation"
	"net/http"
)

func (h *Host) registerRotation() {
	m := rotation.NewMachine()
	h.admin("POST /admin/rotations", func(r *http.Request) (any, []any, error) {
		v, e := body[rotation.Plan](r)
		if e != nil {
			return nil, nil, e
		}
		n, ev, e := m.Schedule(h.DB.domains.Rotation, v, "security-admin")
		if e == nil {
			h.DB.domains.Rotation = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/rotations/{id}/{action}", func(r *http.Request) (any, []any, error) {
		id := r.PathValue("id")
		var n rotation.State
		var ef []rotation.Effect
		var ev []audit.Event
		var e error
		switch r.PathValue("action") {
		case "begin":
			n, ef, ev, e = m.Begin(h.DB.domains.Rotation, id, "admin")
		case "prepared":
			v, err := body[struct {
				NewKeyID  string
				OldKeyIDs []string
			}](r)
			if err != nil {
				return nil, nil, err
			}
			n, ef, ev, e = m.Prepared(h.DB.domains.Rotation, id, v.NewKeyID, v.OldKeyIDs, "admin")
		case "activated":
			n, ef, ev, e = m.Activated(h.DB.domains.Rotation, id, "admin")
		case "migrate":
			v, err := body[struct{ Migrated, Failed, NextBatch uint64 }](r)
			if err != nil {
				return nil, nil, err
			}
			n, ef, ev, e = m.RecordMigration(h.DB.domains.Rotation, id, v.Migrated, v.Failed, v.NextBatch, "worker")
		case "emergency":
			v, err := body[struct{ OldKeyIDs []string }](r)
			if err != nil {
				return nil, nil, err
			}
			n, ef, ev, e = m.EmergencyRevoke(h.DB.domains.Rotation, id, v.OldKeyIDs, "incident-response")
		case "fail":
			n, ev, e = m.Fail(h.DB.domains.Rotation, id, "simulated KMS failure", "worker")
		case "retry":
			n, ef, ev, e = m.Retry(h.DB.domains.Rotation, id, "admin")
		default:
			n, ef, ev, e = m.Complete(h.DB.domains.Rotation, id, "admin")
		}
		if e == nil {
			h.DB.domains.Rotation = n
		}
		return map[string]any{"state": n, "effects": ef}, events(ev), e
	})
}
