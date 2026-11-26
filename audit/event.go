// Package audit defines a unified, persistence-neutral audit event envelope.
package audit

import (
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

const SchemaVersion uint32 = 1

var (
	ErrInvalidEvent      = sdkerr.New(sdkerr.CodeAuditEventInvalid, sdkerr.ClassInvalidArgument, "invalid audit event")
	ErrUnsupportedSchema = sdkerr.New(sdkerr.CodeAuditSchemaUnsupported, sdkerr.ClassFailedPrecondition, "unsupported audit event schema version")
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
	CategoryFederation     Category = "federation"
	CategoryMFA            Category = "mfa"
	CategoryRecovery       Category = "recovery"
	CategoryRisk           Category = "risk"
	CategoryCompliance     Category = "compliance"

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
	SchemaVersion         uint32            `json:"schema_version"`
	EventID               string            `json:"event_id,omitempty"`
	RequestID             string            `json:"request_id,omitempty"`
	CorrelationID         string            `json:"correlation_id,omitempty"`
	TraceID               string            `json:"trace_id,omitempty"`
	Category              Category          `json:"category"`
	Action                string            `json:"action"`
	Outcome               Outcome           `json:"outcome"`
	Code                  sdkerr.Code       `json:"code,omitempty"`
	TenantID              string            `json:"tenant_id,omitempty"`
	AppID                 string            `json:"app_id,omitempty"`
	Actor                 Identity          `json:"actor,omitempty"`
	Subject               Identity          `json:"subject,omitempty"`
	Resource              Resource          `json:"resource,omitempty"`
	CredentialID          string            `json:"credential_id,omitempty"`
	SessionID             string            `json:"session_id,omitempty"`
	DelegationID          string            `json:"delegation_id,omitempty"`
	Permission            string            `json:"permission,omitempty"`
	SourceIP              string            `json:"source_ip,omitempty"`
	UserAgent             string            `json:"user_agent,omitempty"`
	AuthenticationMethods []string          `json:"authentication_methods,omitempty"`
	Assurance             int               `json:"assurance,omitempty"`
	Reason                string            `json:"reason,omitempty"`
	StateVersion          uint64            `json:"state_version,omitempty"`
	At                    time.Time         `json:"at"`
	Details               map[string]string `json:"details,omitempty"`
}

func (e Event) Clone() Event {
	e.Details = maps.Clone(e.Details)
	e.AuthenticationMethods = append([]string(nil), e.AuthenticationMethods...)
	return e
}

type Metadata struct {
	EventID               string
	RequestID             string
	CorrelationID         string
	TraceID               string
	SourceIP              string
	UserAgent             string
	AuthenticationMethods []string
	Assurance             int
}

// WithMetadata enriches an event without overwriting fields already supplied
// by the domain that produced it.
func (e Event) WithMetadata(metadata Metadata) Event {
	if e.EventID == "" {
		e.EventID = metadata.EventID
	}
	if e.RequestID == "" {
		e.RequestID = metadata.RequestID
	}
	if e.CorrelationID == "" {
		e.CorrelationID = metadata.CorrelationID
	}
	if e.TraceID == "" {
		e.TraceID = metadata.TraceID
	}
	if e.SourceIP == "" {
		e.SourceIP = metadata.SourceIP
	}
	if e.UserAgent == "" {
		e.UserAgent = metadata.UserAgent
	}
	if len(e.AuthenticationMethods) == 0 {
		e.AuthenticationMethods = append([]string(nil), metadata.AuthenticationMethods...)
	}
	if e.Assurance == 0 {
		e.Assurance = metadata.Assurance
	}
	return e
}

func Enrich(values []Event, metadata Metadata) []Event {
	out := make([]Event, len(values))
	for index, event := range values {
		out[index] = event.WithMetadata(metadata)
	}
	return out
}

func Clone(values []Event) []Event {
	out := make([]Event, len(values))
	for index, value := range values {
		out[index] = value.Clone()
	}
	return out
}

func (e Event) Valid() bool {
	return e.Validate() == nil
}

// Validate rejects missing/future event formats before persistence or publish.
func (e Event) Validate() error {
	if e.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: got %d, support %d", ErrUnsupportedSchema, e.SchemaVersion, SchemaVersion)
	}
	if !validCategory(e.Category) || strings.TrimSpace(e.Action) == "" || !validOutcome(e.Outcome) || e.At.IsZero() {
		return ErrInvalidEvent
	}
	return nil
}

func validCategory(value Category) bool {
	switch value {
	case CategoryIdentity, CategoryAuthentication, CategoryAuthorization, CategoryCredential, CategorySession, CategoryDelegation,
		CategoryApplication, CategoryTenant, CategoryKey, CategoryFederation, CategoryMFA, CategoryRecovery, CategoryRisk, CategoryCompliance:
		return true
	default:
		return false
	}
}

func validOutcome(value Outcome) bool {
	return value == OutcomeSuccess || value == OutcomeDenied || value == OutcomeFailure
}
