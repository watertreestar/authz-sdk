// Package credential models credential metadata and lifecycle transitions.
// It performs no persistence and never stores plaintext credentials.
package credential

import "time"

type Kind string

const (
	KindPassword     Kind = "password"
	KindAPIKey       Kind = "api_key"
	KindClientSecret Kind = "client_secret"
)

type Status string

const (
	StatusActive    Status = "active"
	StatusSuspended Status = "suspended"
	StatusRevoked   Status = "revoked"
)

type SubjectType string

const (
	SubjectUser    SubjectType = "user"
	SubjectService SubjectType = "service"
)

type SubjectRef struct {
	Type     SubjectType `json:"type"`
	ID       string      `json:"id"`
	TenantID string      `json:"tenant_id,omitempty"`
}

// Verifier is one-way credential verification material. Value may be persisted
// by a host, but must never be copied into events or error messages.
type Verifier struct {
	Scheme string `json:"scheme"`
	KeyID  string `json:"key_id,omitempty"`
	Value  string `json:"value"`
}

type Record struct {
	ID                   string     `json:"id"`
	Kind                 Kind       `json:"kind"`
	Subject              SubjectRef `json:"subject"`
	PublicID             string     `json:"public_id,omitempty"`
	Verifier             Verifier   `json:"verifier"`
	ScopeUnrestricted    bool       `json:"scope_unrestricted,omitempty"`
	Scopes               []string   `json:"scopes,omitempty"`
	AudienceUnrestricted bool       `json:"audience_unrestricted,omitempty"`
	Audience             []string   `json:"audience,omitempty"`
	Status               Status     `json:"status"`
	Version              uint64     `json:"version"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
	ExpiresAt            time.Time  `json:"expires_at,omitempty"`
	ReplacesID           string     `json:"replaces_id,omitempty"`
}

type State struct {
	Version uint64   `json:"version"`
	Records []Record `json:"records,omitempty"`
}

type EventType string

const (
	EventRegistered EventType = "credential_registered"
	EventRotated    EventType = "credential_rotated"
	EventSuspended  EventType = "credential_suspended"
	EventActivated  EventType = "credential_activated"
	EventRevoked    EventType = "credential_revoked"
)

// Event intentionally has no verifier or plaintext field.
type Event struct {
	Type          EventType  `json:"type"`
	CredentialID  string     `json:"credential_id"`
	ReplacementID string     `json:"replacement_id,omitempty"`
	Kind          Kind       `json:"kind"`
	Subject       SubjectRef `json:"subject"`
	Actor         string     `json:"actor,omitempty"`
	At            time.Time  `json:"at"`
	StateVersion  uint64     `json:"state_version"`
}

func (s State) Clone() State {
	out := s
	out.Records = make([]Record, len(s.Records))
	for index, record := range s.Records {
		record.Scopes = append([]string(nil), record.Scopes...)
		record.Audience = append([]string(nil), record.Audience...)
		out.Records[index] = record
	}
	return out
}

func (s State) Find(id string) (Record, bool) {
	for _, record := range s.Records {
		if record.ID == id {
			return record, true
		}
	}
	return Record{}, false
}
