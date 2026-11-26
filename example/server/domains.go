package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	core "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/appreg"
	"github.com/watertreestar/authz-sdk/audit"
	sessionstate "github.com/watertreestar/authz-sdk/authn/session"
	"github.com/watertreestar/authz-sdk/compliance"
	"github.com/watertreestar/authz-sdk/credential"
	"github.com/watertreestar/authz-sdk/credential/refresh"
	"github.com/watertreestar/authz-sdk/delegation"
	"github.com/watertreestar/authz-sdk/federation"
	"github.com/watertreestar/authz-sdk/identity"
	"github.com/watertreestar/authz-sdk/mfa"
	"github.com/watertreestar/authz-sdk/recovery"
	"github.com/watertreestar/authz-sdk/relationship"
	"github.com/watertreestar/authz-sdk/rotation"
	"github.com/watertreestar/authz-sdk/tenant"
)

// All domain snapshots and the event log belong to the same host database.
// HTTP commands publish snapshots/events atomically under Database.mu.
type domainDatabase struct {
	Passkeys       map[string]passkey
	Sessions       sessionstate.State
	RecoveryCodes  mfa.RecoveryCodeSet
	MachineClients *machineClients
	HMAC           *hmacAdapter
	Identity       identity.State
	Credentials    credential.State
	Tenant         tenant.State
	Apps           appreg.State
	Delegation     delegation.State
	MFA            mfa.State
	Recovery       recovery.State
	Federation     federation.State
	Rotation       rotation.State
	Compliance     compliance.State
	Relationship   relationship.State
	Schema         relationship.Schema
	Refresh        refresh.State
	Events         []any
	Profiles       map[string]map[string]any
	Artifacts      map[string]any
}
type domainCommand func(*http.Request) (any, []any, error)

func events[T any](v []T) []any {
	out := make([]any, len(v))
	for i, e := range v {
		out[i] = e
	}
	return out
}
func body[T any](r *http.Request) (T, error) {
	var v T
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	err := d.Decode(&v)
	if err == nil && d.Decode(&struct{}{}) != io.EOF {
		err = errors.New("trailing JSON")
	}
	return v, err
}
func (h *Host) admin(pattern string, cmd domainCommand) {
	h.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		user, password, ok := r.BasicAuth()
		if !ok || !equal(user, "admin") || !equal(password, "admin-password") {
			oauthError(w, 401, "invalid_client")
			return
		}
		h.DB.mu.Lock()
		defer h.DB.mu.Unlock()
		// Fault injection is checked before command execution, so a failed command
		// cannot publish partial state/events. Other handlers use staged snapshots.
		if h.DB.fail() {
			oauthError(w, 503, "temporarily_unavailable")
			return
		}
		out, ev, err := cmd(r)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		h.DB.domains.Events = append(h.DB.domains.Events, ev...)
		writeJSON(w, 200, out)
	})
}
func (h *Host) registerDomains() error {
	h.DB.domains.Profiles = map[string]map[string]any{}
	h.DB.domains.Passkeys = map[string]passkey{}
	h.DB.domains.Artifacts = map[string]any{}
	reg := core.NewRegistry()
	for _, c := range []core.Capability{{Code: "reports", Name: "Reports"}, {Code: "orders", Name: "Orders"}} {
		if err := reg.RegisterCapability(c); err != nil {
			return err
		}
	}
	for _, p := range []core.Permission{{Code: "report:read", Name: "Read", Capability: "reports"}, {Code: "report:export", Name: "Export", Capability: "reports", DependsOn: []string{"report:read"}}, {Code: "order:read", Name: "Read", Capability: "orders"}, {Code: "order:write", Name: "Write", Capability: "orders"}} {
		if err := reg.RegisterPermission(p); err != nil {
			return err
		}
	}
	if err := reg.RegisterModule(core.Module{Code: "base", Name: "Base"}); err != nil {
		return err
	}
	if err := reg.RegisterModule(core.Module{Code: "reporting", Name: "Reporting", DependsOn: []string{"base"}}); err != nil {
		return err
	}
	if err := reg.RegisterFeature(core.Feature{Code: "report.view", Name: "View", Module: "base", Permissions: []string{"report:read"}}); err != nil {
		return err
	}
	if err := reg.RegisterFeature(core.Feature{Code: "report.export", Name: "Export", Module: "reporting", Permissions: []string{"report:export"}, DependsOn: []string{"report.view"}}); err != nil {
		return err
	}
	tm, err := tenant.NewMachine(reg)
	if err != nil {
		return err
	}
	am, err := appreg.NewMachine(reg)
	if err != nil {
		return err
	}
	h.registerIdentity()
	h.registerTenant(reg, tm, am)
	h.registerReportRoutes(reg)
	h.registerDelegation()
	h.registerMFA()
	h.registerSessionJourneys()
	h.registerLogoutScopes()
	h.registerPasskey()
	h.registerFederation()
	h.registerExternalOIDC()
	h.registerCompliance()
	h.registerRotation()
	h.registerKeyProfiles()
	h.registerRefresh()
	h.registerRelationship()
	h.registerSecurity()
	if err := h.registerLadonRoutes(); err != nil {
		return err
	}
	if err := h.registerMachineClients(); err != nil {
		return err
	}
	if err := h.registerAccessJourneys(); err != nil {
		return err
	}
	if err := h.registerMTLS(); err != nil {
		return err
	}
	if err := h.registerHMAC(); err != nil {
		return err
	}
	h.admin("GET /admin/audit", func(r *http.Request) (any, []any, error) { return h.DB.domains.Events, nil, nil })
	h.admin("GET /admin/audit/report", func(r *http.Request) (any, []any, error) {
		var list []audit.Event
		for _, e := range h.DB.domains.Events {
			if a, ok := e.(audit.Event); ok {
				list = append(list, a)
			}
		}
		report, err := compliance.BuildAuditReport(r.URL.Query().Get("tenant"), time.Now().Add(-24*time.Hour), time.Now().Add(time.Hour), list)
		return report, nil, err
	})
	return nil
}
