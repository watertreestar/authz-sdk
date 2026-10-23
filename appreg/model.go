// Package appreg models application registration and tenant installation as pure state transitions.
// It does not store secrets, verify credentials, expose HTTP endpoints, or issue tokens.
package appreg

import (
	"time"

	"authz-sdk/tenant"
)

type App struct {
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	Description      string    `json:"description,omitempty"`
	RequestedScopes  []string  `json:"requested_scopes"`
	AllowedAudiences []string  `json:"allowed_audiences"`
	Published        bool      `json:"published"`
	CreatedAt        time.Time `json:"created_at,omitempty"`
}

type Installation struct {
	TenantID         string        `json:"tenant_id"`
	AppID            string        `json:"app_id"`
	ServiceSubjectID string        `json:"service_subject_id"`
	ApprovedScopes   []string      `json:"approved_scopes"`
	Audiences        []string      `json:"audiences"`
	Projects         []string      `json:"projects,omitempty"`
	Status           tenant.Status `json:"status"`
	InstalledBy      string        `json:"installed_by,omitempty"`
	InstalledAt      time.Time     `json:"installed_at,omitempty"`
}

type Delegation struct {
	ID         string    `json:"id"`
	TenantID   string    `json:"tenant_id"`
	AppID      string    `json:"app_id"`
	SubjectID  string    `json:"subject_id"`
	Audience   string    `json:"audience"`
	Scopes     []string  `json:"scopes"`
	ExpiresAt  time.Time `json:"expires_at"`
	ApprovedBy string    `json:"approved_by,omitempty"`
}

type State struct {
	Version       uint64         `json:"version"`
	Apps          []App          `json:"apps,omitempty"`
	Installations []Installation `json:"installations,omitempty"`
	Delegations   []Delegation   `json:"delegations,omitempty"`
}

func (s State) Clone() State {
	out := State{Version: s.Version}
	out.Apps = make([]App, len(s.Apps))
	for i, app := range s.Apps {
		app.RequestedScopes = append([]string(nil), app.RequestedScopes...)
		app.AllowedAudiences = append([]string(nil), app.AllowedAudiences...)
		out.Apps[i] = app
	}
	out.Installations = make([]Installation, len(s.Installations))
	for i, installation := range s.Installations {
		installation.ApprovedScopes = append([]string(nil), installation.ApprovedScopes...)
		installation.Audiences = append([]string(nil), installation.Audiences...)
		installation.Projects = append([]string(nil), installation.Projects...)
		out.Installations[i] = installation
	}
	out.Delegations = make([]Delegation, len(s.Delegations))
	for i, delegation := range s.Delegations {
		delegation.Scopes = append([]string(nil), delegation.Scopes...)
		out.Delegations[i] = delegation
	}
	return out
}

type Event struct {
	Type        string              `json:"type"`
	TenantID    string              `json:"tenant_id,omitempty"`
	AggregateID string              `json:"aggregate_id"`
	ActorID     string              `json:"actor_id,omitempty"`
	At          time.Time           `json:"at"`
	Data        map[string][]string `json:"data,omitempty"`
}
