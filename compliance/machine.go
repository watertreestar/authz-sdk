package compliance

import (
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

var (
	ErrInvalid       = sdkerr.New(sdkerr.CodeComplianceInvalid, sdkerr.ClassInvalidArgument, "invalid compliance operation")
	ErrNotFound      = sdkerr.New(sdkerr.CodeComplianceInvalid, sdkerr.ClassNotFound, "compliance aggregate not found")
	ErrProofRequired = sdkerr.New(sdkerr.CodeComplianceInvalid, sdkerr.ClassFailedPrecondition, "host execution proof is required")
)

type Machine struct{ now func() time.Time }

func NewMachine(clock func() time.Time) *Machine {
	if clock == nil {
		clock = time.Now
	}
	return &Machine{now: clock}
}

func (m *Machine) RegisterRetentionPolicy(state State, policy RetentionPolicy, actor string) (State, []audit.Event, error) {
	policy.ID, policy.TenantID = trim(policy.ID), trim(policy.TenantID)
	policy.ResourceTypes = normalize(policy.ResourceTypes)
	if policy.ID == "" || policy.TenantID == "" || len(policy.ResourceTypes) == 0 || policy.Retention <= 0 || !slices.Contains([]RetentionAction{RetentionArchive, RetentionAnonymize, RetentionDelete}, policy.Action) || policyIndex(state, policy.ID) >= 0 {
		return state, nil, ErrInvalid
	}
	now := m.now()
	policy.Status, policy.Version, policy.CreatedAt, policy.UpdatedAt = StatusActive, 1, now, now
	next := state.Clone()
	next.Version++
	next.Policies = append(next.Policies, policy)
	return next, []audit.Event{m.event("compliance.retention_policy_registered", policy.TenantID, policy.ID, actor, next.Version)}, nil
}

func (m *Machine) SetRetentionPolicyStatus(state State, id string, status Status, actor string) (State, []audit.Event, error) {
	i := policyIndex(state, id)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	from := state.Policies[i].Status
	valid := status == StatusSuspended && from == StatusActive || status == StatusActive && from == StatusSuspended || status == StatusRevoked && from != StatusRevoked
	if !valid {
		return state, nil, ErrInvalid
	}
	next := state.Clone()
	next.Version++
	next.Policies[i].Status = status
	next.Policies[i].Version++
	next.Policies[i].UpdatedAt = m.now()
	return next, []audit.Event{m.event("compliance.retention_policy_status_changed", next.Policies[i].TenantID, id, actor, next.Version)}, nil
}

func (m *Machine) PlanRetention(state State, id string, targets []RetentionTarget, actor string) ([]Effect, []audit.Event, error) {
	i := policyIndex(state, id)
	if i < 0 {
		return nil, nil, ErrNotFound
	}
	policy := state.Policies[i]
	if policy.Status != StatusActive {
		return nil, nil, ErrInvalid
	}
	effects := []Effect{}
	for _, target := range targets {
		if trim(target.TenantID) != policy.TenantID || !slices.Contains(policy.ResourceTypes, trim(target.ResourceType)) || trim(target.ResourceID) == "" || target.CreatedAt.IsZero() {
			return nil, nil, ErrInvalid
		}
		if target.LegalHold || m.now().Before(target.CreatedAt.Add(policy.Retention)) {
			continue
		}
		typeValue := EffectDeleteResource
		if policy.Action == RetentionArchive {
			typeValue = EffectArchiveResource
		}
		if policy.Action == RetentionAnonymize {
			typeValue = EffectAnonymizeResource
		}
		effects = append(effects, Effect{Type: typeValue, TenantID: policy.TenantID, RequestID: policy.ID, ResourceType: target.ResourceType, ResourceID: target.ResourceID})
	}
	return effects, []audit.Event{m.event("compliance.retention_planned", policy.TenantID, policy.ID, actor, state.Version)}, nil
}

func (m *Machine) BeginDeletion(state State, request PrivacyDeletionRequest, actor string) (State, []audit.Event, error) {
	request.ID, request.TenantID, request.SubjectID = trim(request.ID), trim(request.TenantID), trim(request.SubjectID)
	request.Scopes = normalizeScopes(request.Scopes)
	request.LegalHoldExceptions = normalize(request.LegalHoldExceptions)
	if request.ID == "" || request.TenantID == "" || request.SubjectID == "" || len(request.Scopes) == 0 || !m.now().Before(request.ExpiresAt) || deletionIndex(state, request.ID) >= 0 {
		return state, nil, ErrInvalid
	}
	now := m.now()
	request.Status, request.Version, request.CreatedAt, request.UpdatedAt = StatusPending, 1, now, now
	next := state.Clone()
	next.Version++
	next.Deletions = append(next.Deletions, request)
	return next, []audit.Event{m.event("compliance.deletion_requested", request.TenantID, request.ID, actor, next.Version)}, nil
}

func (m *Machine) DecideDeletion(state State, id string, approve bool, actor string) (State, []audit.Event, error) {
	i := deletionIndex(state, id)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	request := state.Deletions[i]
	if request.Status != StatusPending || !m.now().Before(request.ExpiresAt) {
		return state, nil, ErrInvalid
	}
	status, action := StatusDenied, "compliance.deletion_denied"
	if approve {
		status, action = StatusApproved, "compliance.deletion_approved"
	}
	next := state.Clone()
	next.Version++
	next.Deletions[i].Status = status
	next.Deletions[i].Version++
	next.Deletions[i].UpdatedAt = m.now()
	return next, []audit.Event{m.event(action, request.TenantID, request.ID, actor, next.Version)}, nil
}

func (m *Machine) PrepareDeletion(state State, id, actor string) (State, []Effect, []audit.Event, error) {
	i := deletionIndex(state, id)
	if i < 0 {
		return state, nil, nil, ErrNotFound
	}
	request := state.Deletions[i]
	if request.Status != StatusApproved || !m.now().Before(request.ExpiresAt) {
		return state, nil, nil, ErrInvalid
	}
	next := state.Clone()
	next.Version++
	next.Deletions[i].Status = StatusExecuting
	next.Deletions[i].Version++
	next.Deletions[i].UpdatedAt = m.now()
	effect := Effect{Type: EffectDeleteSubjectData, TenantID: request.TenantID, RequestID: request.ID, SubjectID: request.SubjectID, Scopes: cloneScopes(request.Scopes), LegalHoldExceptions: append([]string(nil), request.LegalHoldExceptions...)}
	return next, []Effect{effect}, []audit.Event{m.event("compliance.deletion_prepared", request.TenantID, request.ID, actor, next.Version)}, nil
}

func (m *Machine) ConfirmDeletion(state State, id string, proof ExecutionProof, actor string) (State, []audit.Event, error) {
	i := deletionIndex(state, id)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	request := state.Deletions[i]
	if request.Status != StatusExecuting || trim(proof.RequestID) != request.ID || trim(proof.TenantID) != request.TenantID || trim(proof.SubjectID) != request.SubjectID || trim(proof.ExecutionID) == "" || proof.NewVersion <= proof.PreviousVersion || proof.CompletedAt.Before(request.UpdatedAt) || proof.CompletedAt.After(m.now()) {
		return state, []audit.Event{m.denied("compliance.deletion_confirm", request.TenantID, request.ID, actor, ErrProofRequired)}, ErrProofRequired
	}
	next := state.Clone()
	next.Version++
	next.Deletions[i].Status = StatusCompleted
	next.Deletions[i].Version++
	next.Deletions[i].UpdatedAt = m.now()
	return next, []audit.Event{m.event("compliance.deletion_completed", request.TenantID, request.ID, actor, next.Version)}, nil
}

func (m *Machine) CancelDeletion(state State, id, actor string) (State, []audit.Event, error) {
	i := deletionIndex(state, id)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	request := state.Deletions[i]
	if request.Status != StatusPending && request.Status != StatusApproved {
		return state, nil, ErrInvalid
	}
	next := state.Clone()
	next.Version++
	next.Deletions[i].Status = StatusCancelled
	next.Deletions[i].Version++
	next.Deletions[i].UpdatedAt = m.now()
	return next, []audit.Event{m.event("compliance.deletion_cancelled", request.TenantID, request.ID, actor, next.Version)}, nil
}

func (m *Machine) BeginExport(state State, request ComplianceExportRequest, actor string) (State, []audit.Event, error) {
	request.ID, request.TenantID, request.SubjectID, request.Format = trim(request.ID), trim(request.TenantID), trim(request.SubjectID), strings.ToLower(trim(request.Format))
	request.Scopes = normalizeScopes(request.Scopes)
	if request.ID == "" || request.TenantID == "" || len(request.Scopes) == 0 || !slices.Contains([]string{"json", "csv", "parquet"}, request.Format) || !m.now().Before(request.ExpiresAt) || exportIndex(state, request.ID) >= 0 {
		return state, nil, ErrInvalid
	}
	now := m.now()
	request.Status, request.Version, request.CreatedAt, request.UpdatedAt = StatusPending, 1, now, now
	next := state.Clone()
	next.Version++
	next.Exports = append(next.Exports, request)
	return next, []audit.Event{m.event("compliance.export_requested", request.TenantID, request.ID, actor, next.Version)}, nil
}

func (m *Machine) DecideExport(state State, id string, approve bool, actor string) (State, []audit.Event, error) {
	i := exportIndex(state, id)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	request := state.Exports[i]
	if request.Status != StatusPending || !m.now().Before(request.ExpiresAt) {
		return state, nil, ErrInvalid
	}
	status, action := StatusDenied, "compliance.export_denied"
	if approve {
		status, action = StatusApproved, "compliance.export_approved"
	}
	next := state.Clone()
	next.Version++
	next.Exports[i].Status = status
	next.Exports[i].Version++
	next.Exports[i].UpdatedAt = m.now()
	return next, []audit.Event{m.event(action, request.TenantID, request.ID, actor, next.Version)}, nil
}

func (m *Machine) PrepareExport(state State, id, actor string) (State, []Effect, []audit.Event, error) {
	i := exportIndex(state, id)
	if i < 0 {
		return state, nil, nil, ErrNotFound
	}
	request := state.Exports[i]
	if request.Status != StatusApproved || !m.now().Before(request.ExpiresAt) {
		return state, nil, nil, ErrInvalid
	}
	next := state.Clone()
	next.Version++
	next.Exports[i].Status = StatusGenerating
	next.Exports[i].Version++
	next.Exports[i].UpdatedAt = m.now()
	effect := Effect{Type: EffectGenerateExport, TenantID: request.TenantID, RequestID: request.ID, SubjectID: request.SubjectID, Scopes: cloneScopes(request.Scopes), Format: request.Format}
	return next, []Effect{effect}, []audit.Event{m.event("compliance.export_prepared", request.TenantID, request.ID, actor, next.Version)}, nil
}

func (m *Machine) ConfirmExport(state State, id string, proof ExportProof, actor string) (State, []audit.Event, error) {
	i := exportIndex(state, id)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	request := state.Exports[i]
	if request.Status != StatusGenerating || trim(proof.RequestID) != request.ID || trim(proof.TenantID) != request.TenantID || trim(proof.ArtifactRef) == "" || proof.NewVersion <= proof.PreviousVersion || proof.CompletedAt.Before(request.UpdatedAt) || proof.CompletedAt.After(m.now()) {
		return state, []audit.Event{m.denied("compliance.export_confirm", request.TenantID, request.ID, actor, ErrProofRequired)}, ErrProofRequired
	}
	next := state.Clone()
	next.Version++
	next.Exports[i].Status = StatusCompleted
	next.Exports[i].ArtifactRef = trim(proof.ArtifactRef)
	next.Exports[i].Version++
	next.Exports[i].UpdatedAt = m.now()
	return next, []audit.Event{m.event("compliance.export_completed", request.TenantID, request.ID, actor, next.Version)}, nil
}

func (m *Machine) FailExport(state State, id, actor string) (State, []audit.Event, error) {
	return m.setExportStatus(state, id, StatusGenerating, StatusFailed, "compliance.export_failed", actor)
}
func (m *Machine) RetryExport(state State, id, actor string) (State, []audit.Event, error) {
	return m.setExportStatus(state, id, StatusFailed, StatusApproved, "compliance.export_retry_requested", actor)
}

func (m *Machine) Expire(state State, id, actor string) (State, []audit.Event, error) {
	if i := deletionIndex(state, id); i >= 0 {
		request := state.Deletions[i]
		if m.now().Before(request.ExpiresAt) || !slices.Contains([]Status{StatusPending, StatusApproved, StatusExecuting}, request.Status) {
			return state, nil, ErrInvalid
		}
		next := state.Clone()
		next.Version++
		next.Deletions[i].Status = StatusExpired
		next.Deletions[i].Version++
		next.Deletions[i].UpdatedAt = m.now()
		return next, []audit.Event{m.event("compliance.deletion_expired", request.TenantID, id, actor, next.Version)}, nil
	}
	if i := exportIndex(state, id); i >= 0 {
		request := state.Exports[i]
		if m.now().Before(request.ExpiresAt) || !slices.Contains([]Status{StatusPending, StatusApproved, StatusGenerating, StatusFailed}, request.Status) {
			return state, nil, ErrInvalid
		}
		next := state.Clone()
		next.Version++
		next.Exports[i].Status = StatusExpired
		next.Exports[i].Version++
		next.Exports[i].UpdatedAt = m.now()
		return next, []audit.Event{m.event("compliance.export_expired", request.TenantID, id, actor, next.Version)}, nil
	}
	return state, nil, ErrNotFound
}

func (m *Machine) setExportStatus(state State, id string, from, to Status, action, actor string) (State, []audit.Event, error) {
	i := exportIndex(state, id)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	request := state.Exports[i]
	if request.Status != from || !m.now().Before(request.ExpiresAt) {
		return state, nil, ErrInvalid
	}
	next := state.Clone()
	next.Version++
	next.Exports[i].Status = to
	next.Exports[i].Version++
	next.Exports[i].UpdatedAt = m.now()
	return next, []audit.Event{m.event(action, request.TenantID, id, actor, next.Version)}, nil
}
func (m *Machine) event(action, tenantID, id, actor string, version uint64) audit.Event {
	return audit.Event{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryCompliance, Action: action, Outcome: audit.OutcomeSuccess, TenantID: tenantID, Actor: audit.Identity{ID: actor, TenantID: tenantID}, Resource: audit.Resource{Type: "compliance", ID: id, TenantID: tenantID}, StateVersion: version, At: m.now()}
}
func (m *Machine) denied(action, tenantID, id, actor string, err error) audit.Event {
	value := m.event(action, tenantID, id, actor, 0)
	value.Outcome = audit.OutcomeDenied
	value.Code = sdkerr.CodeOf(err)
	return value
}
func policyIndex(s State, id string) int {
	for i := range s.Policies {
		if s.Policies[i].ID == trim(id) {
			return i
		}
	}
	return -1
}
func deletionIndex(s State, id string) int {
	for i := range s.Deletions {
		if s.Deletions[i].ID == trim(id) {
			return i
		}
	}
	return -1
}
func exportIndex(s State, id string) int {
	for i := range s.Exports {
		if s.Exports[i].ID == trim(id) {
			return i
		}
	}
	return -1
}
func trim(v string) string { return strings.TrimSpace(v) }
func normalize(values []string) []string {
	result := []string{}
	for _, value := range values {
		value = trim(value)
		if value != "" && !slices.Contains(result, value) {
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}
func normalizeScopes(scopes []ResourceScope) []ResourceScope {
	result := make([]ResourceScope, 0, len(scopes))
	for _, scope := range scopes {
		scope.ResourceType = trim(scope.ResourceType)
		scope.ResourceIDs = normalize(scope.ResourceIDs)
		if scope.ResourceType != "" {
			result = append(result, scope)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ResourceType < result[j].ResourceType })
	return result
}
