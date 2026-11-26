package server

import (
	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/compliance"
	"net/http"
	"time"
)

func (h *Host) registerCompliance() {
	m := compliance.NewMachine(time.Now)
	h.admin("POST /admin/profiles/{tenant}/{id}", func(r *http.Request) (any, []any, error) {
		v, e := body[map[string]any](r)
		if e != nil {
			return nil, nil, e
		}
		h.DB.domains.Profiles[r.PathValue("tenant")+"/"+r.PathValue("id")] = v
		return v, nil, nil
	})
	h.admin("GET /admin/profiles/{tenant}/{id}", func(r *http.Request) (any, []any, error) {
		v, ok := h.DB.domains.Profiles[r.PathValue("tenant")+"/"+r.PathValue("id")]
		if !ok {
			return nil, nil, compliance.ErrInvalid
		}
		return v, nil, nil
	})
	h.admin("GET /admin/compliance/artifacts/{id}", func(r *http.Request) (any, []any, error) {
		v, ok := h.DB.domains.Artifacts["memory://exports/"+r.PathValue("id")]
		if !ok {
			return nil, nil, compliance.ErrInvalid
		}
		return v, nil, nil
	})
	h.admin("POST /admin/compliance/retention", func(r *http.Request) (any, []any, error) {
		v, e := body[compliance.RetentionPolicy](r)
		if e != nil {
			return nil, nil, e
		}
		n, ev, e := m.RegisterRetentionPolicy(h.DB.domains.Compliance, v, "privacy-admin")
		if e == nil {
			h.DB.domains.Compliance = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/compliance/retention/{id}/execute", func(r *http.Request) (any, []any, error) {
		v, e := body[[]compliance.RetentionTarget](r)
		if e != nil {
			return nil, nil, e
		}
		ef, ev, e := m.PlanRetention(h.DB.domains.Compliance, r.PathValue("id"), v, "worker")
		if e != nil {
			return nil, nil, e
		}
		for _, x := range ef {
			delete(h.DB.domains.Artifacts, x.ResourceID)
		}
		return ef, events(ev), nil
	})
	h.admin("POST /admin/compliance/deletions", func(r *http.Request) (any, []any, error) {
		v, e := body[compliance.PrivacyDeletionRequest](r)
		if e != nil {
			return nil, nil, e
		}
		n, ev, e := m.BeginDeletion(h.DB.domains.Compliance, v, "alice")
		if e == nil {
			h.DB.domains.Compliance = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/compliance/deletions/{id}/approve", func(r *http.Request) (any, []any, error) {
		n, ev, e := m.DecideDeletion(h.DB.domains.Compliance, r.PathValue("id"), true, "privacy-admin")
		if e == nil {
			h.DB.domains.Compliance = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/compliance/deletions/{id}/execute", func(r *http.Request) (any, []any, error) {
		n, _, ev, e := m.PrepareDeletion(h.DB.domains.Compliance, r.PathValue("id"), "worker")
		if e != nil {
			return nil, nil, e
		}
		var req compliance.PrivacyDeletionRequest
		for _, v := range n.Deletions {
			if v.ID == r.PathValue("id") {
				req = v
			}
		}
		n, done, e := m.ConfirmDeletion(n, req.ID, compliance.ExecutionProof{RequestID: req.ID, TenantID: req.TenantID, SubjectID: req.SubjectID, ExecutionID: random(), PreviousVersion: 1, NewVersion: 2, CompletedAt: time.Now()}, "worker")
		if e == nil {
			delete(h.DB.domains.Profiles, req.TenantID+"/"+req.SubjectID)
			h.DB.domains.Compliance = n
		}
		return n, append(events(ev), events(done)...), e
	})
	h.admin("POST /admin/compliance/exports", func(r *http.Request) (any, []any, error) {
		v, e := body[compliance.ComplianceExportRequest](r)
		if e != nil {
			return nil, nil, e
		}
		n, ev, e := m.BeginExport(h.DB.domains.Compliance, v, "alice")
		if e == nil {
			h.DB.domains.Compliance = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/compliance/exports/{id}/fail", func(r *http.Request) (any, []any, error) {
		id := r.PathValue("id")
		n, ev, e := m.DecideExport(h.DB.domains.Compliance, id, true, "admin")
		if e != nil {
			return nil, nil, e
		}
		n, _, ev2, e := m.PrepareExport(n, id, "worker")
		if e != nil {
			return nil, nil, e
		}
		n, ev3, e := m.FailExport(n, id, "worker")
		if e == nil {
			h.DB.domains.Compliance = n
		}
		return n, append(append(events(ev), events(ev2)...), events(ev3)...), e
	})
	h.admin("POST /admin/compliance/exports/{id}/retry", func(r *http.Request) (any, []any, error) {
		n, ev, e := m.RetryExport(h.DB.domains.Compliance, r.PathValue("id"), "admin")
		if e == nil {
			h.DB.domains.Compliance = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/compliance/exports/{id}/execute", func(r *http.Request) (any, []any, error) {
		id := r.PathValue("id")
		n := h.DB.domains.Compliance
		var ev []audit.Event
		var e error
		for _, req := range n.Exports {
			if req.ID == id && req.Status == compliance.StatusPending {
				n, ev, e = m.DecideExport(n, id, true, "privacy-admin")
			}
		}
		if e != nil {
			return nil, nil, e
		}
		n, _, ev2, e := m.PrepareExport(n, id, "worker")
		if e != nil {
			return nil, nil, e
		}
		var req compliance.ComplianceExportRequest
		for _, v := range n.Exports {
			if v.ID == id {
				req = v
			}
		}
		ref := "memory://exports/" + id
		n, done, e := m.ConfirmExport(n, id, compliance.ExportProof{RequestID: id, TenantID: req.TenantID, ArtifactRef: ref, PreviousVersion: 1, NewVersion: 2, CompletedAt: time.Now()}, "worker")
		if e == nil {
			h.DB.domains.Artifacts[ref] = h.DB.domains.Profiles[req.TenantID+"/"+req.SubjectID]
			h.DB.domains.Compliance = n
		}
		return n, append(append(events(ev), events(ev2)...), events(done)...), e
	})
}
