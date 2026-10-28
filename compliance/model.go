// Package compliance models retention, privacy deletion and export workflows
// as pure state transitions. It never reads, writes, deletes or exports host data.
package compliance

import "time"

type Status string
type RetentionAction string
type EffectType string

const (
	StatusPending    Status = "pending"
	StatusApproved   Status = "approved"
	StatusExecuting  Status = "executing"
	StatusGenerating Status = "generating"
	StatusCompleted  Status = "completed"
	StatusDenied     Status = "denied"
	StatusCancelled  Status = "cancelled"
	StatusExpired    Status = "expired"
	StatusFailed     Status = "failed"
	StatusActive     Status = "active"
	StatusSuspended  Status = "suspended"
	StatusRevoked    Status = "revoked"

	RetentionArchive   RetentionAction = "archive"
	RetentionAnonymize RetentionAction = "anonymize"
	RetentionDelete    RetentionAction = "delete"

	EffectArchiveResource   EffectType = "archive_resource"
	EffectAnonymizeResource EffectType = "anonymize_resource"
	EffectDeleteResource    EffectType = "delete_resource"
	EffectDeleteSubjectData EffectType = "delete_subject_data"
	EffectGenerateExport    EffectType = "generate_compliance_export"
)

type ResourceScope struct {
	ResourceType string   `json:"resource_type"`
	ResourceIDs  []string `json:"resource_ids,omitempty"`
}

type RetentionPolicy struct {
	ID            string          `json:"id"`
	TenantID      string          `json:"tenant_id"`
	ResourceTypes []string        `json:"resource_types"`
	Retention     time.Duration   `json:"retention"`
	Action        RetentionAction `json:"action"`
	Status        Status          `json:"status"`
	Version       uint64          `json:"version"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

type RetentionTarget struct {
	TenantID     string
	ResourceType string
	ResourceID   string
	CreatedAt    time.Time
	LegalHold    bool
}

type PrivacyDeletionRequest struct {
	ID                  string          `json:"id"`
	TenantID            string          `json:"tenant_id"`
	SubjectID           string          `json:"subject_id"`
	Scopes              []ResourceScope `json:"scopes"`
	LegalHoldExceptions []string        `json:"legal_hold_exceptions,omitempty"`
	Status              Status          `json:"status"`
	ExpiresAt           time.Time       `json:"expires_at"`
	Version             uint64          `json:"version"`
	CreatedAt           time.Time       `json:"created_at"`
	UpdatedAt           time.Time       `json:"updated_at"`
}

type ComplianceExportRequest struct {
	ID          string          `json:"id"`
	TenantID    string          `json:"tenant_id"`
	SubjectID   string          `json:"subject_id,omitempty"`
	Scopes      []ResourceScope `json:"scopes"`
	Format      string          `json:"format"`
	Status      Status          `json:"status"`
	ArtifactRef string          `json:"artifact_ref,omitempty"`
	ExpiresAt   time.Time       `json:"expires_at"`
	Version     uint64          `json:"version"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

type State struct {
	Version   uint64                    `json:"version"`
	Policies  []RetentionPolicy         `json:"retention_policies,omitempty"`
	Deletions []PrivacyDeletionRequest  `json:"privacy_deletions,omitempty"`
	Exports   []ComplianceExportRequest `json:"compliance_exports,omitempty"`
}

type Effect struct {
	Type                EffectType      `json:"type"`
	TenantID            string          `json:"tenant_id"`
	RequestID           string          `json:"request_id,omitempty"`
	SubjectID           string          `json:"subject_id,omitempty"`
	ResourceType        string          `json:"resource_type,omitempty"`
	ResourceID          string          `json:"resource_id,omitempty"`
	Scopes              []ResourceScope `json:"scopes,omitempty"`
	LegalHoldExceptions []string        `json:"legal_hold_exceptions,omitempty"`
	Format              string          `json:"format,omitempty"`
}

type ExecutionProof struct {
	RequestID       string
	TenantID        string
	SubjectID       string
	ExecutionID     string
	PreviousVersion uint64
	NewVersion      uint64
	CompletedAt     time.Time
}

type ExportProof struct {
	RequestID       string
	TenantID        string
	ArtifactRef     string
	PreviousVersion uint64
	NewVersion      uint64
	CompletedAt     time.Time
}

func (state State) Clone() State {
	out := state
	out.Policies = append([]RetentionPolicy(nil), state.Policies...)
	for i := range out.Policies {
		out.Policies[i].ResourceTypes = append([]string(nil), out.Policies[i].ResourceTypes...)
	}
	out.Deletions = append([]PrivacyDeletionRequest(nil), state.Deletions...)
	for i := range out.Deletions {
		out.Deletions[i].Scopes = cloneScopes(out.Deletions[i].Scopes)
		out.Deletions[i].LegalHoldExceptions = append([]string(nil), out.Deletions[i].LegalHoldExceptions...)
	}
	out.Exports = append([]ComplianceExportRequest(nil), state.Exports...)
	for i := range out.Exports {
		out.Exports[i].Scopes = cloneScopes(out.Exports[i].Scopes)
	}
	return out
}

func cloneScopes(scopes []ResourceScope) []ResourceScope {
	out := append([]ResourceScope(nil), scopes...)
	for i := range out {
		out[i].ResourceIDs = append([]string(nil), out[i].ResourceIDs...)
	}
	return out
}
