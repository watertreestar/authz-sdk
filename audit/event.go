// Package audit defines a unified, persistence-neutral audit event envelope.
package audit

import (
	"maps"
	"strings"
	"time"

	"authz-sdk/sdkerr"
)

type Category string
type Outcome string

const (
	CategoryIdentity       Category = "identity"
	CategoryAuthentication Category = "authentication"
	CategoryAuthorization  Category = "authorization"
	CategoryCredential     Category = "credential"
	CategorySession        Category = "session"
	CategoryDelegation     Category = "delegation"
	CategoryApplication    Category = "application"
	CategoryTenant         Category = "tenant"
	CategoryKey            Category = "key"

	OutcomeSuccess Outcome = "success"
	OutcomeDenied  Outcome = "denied"
	OutcomeFailure Outcome = "failure"
)

type Identity struct {
	Type     string `json:"type,omitempty"`
	ID       string `json:"id,omitempty"`
	TenantID string `json:"tenant_id,omitempty"`
}

type Resource struct {
	Type      string `json:"type,omitempty"`
	ID        string `json:"id,omitempty"`
	TenantID  string `json:"tenant_id,omitempty"`
	ProjectID string `json:"project_id,omitempty"`
	AppID     string `json:"app_id,omitempty"`
}

type Event struct {
	Category     Category          `json:"category"`
	Action       string            `json:"action"`
	Outcome      Outcome           `json:"outcome"`
	Code         sdkerr.Code       `json:"code,omitempty"`
	TenantID     string            `json:"tenant_id,omitempty"`
	AppID        string            `json:"app_id,omitempty"`
	Actor        Identity          `json:"actor,omitempty"`
	Subject      Identity          `json:"subject,omitempty"`
	Resource     Resource          `json:"resource,omitempty"`
	CredentialID string            `json:"credential_id,omitempty"`
	SessionID    string            `json:"session_id,omitempty"`
	DelegationID string            `json:"delegation_id,omitempty"`
	Permission   string            `json:"permission,omitempty"`
	Reason       string            `json:"reason,omitempty"`
	StateVersion uint64            `json:"state_version,omitempty"`
	At           time.Time         `json:"at"`
	Details      map[string]string `json:"details,omitempty"`
}

func (e Event) Clone() Event {
	e.Details = maps.Clone(e.Details)
	return e
}

func Clone(values []Event) []Event {
	out := make([]Event, len(values))
	for index, value := range values {
		out[index] = value.Clone()
	}
	return out
}

func (e Event) Valid() bool {
	return e.Category != "" && strings.TrimSpace(e.Action) != "" && e.Outcome != "" && !e.At.IsZero()
}
