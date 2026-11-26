// Package rotation coordinates signing-key, pepper and digest-key rotation as
// pure state and provider-operation effects.
package rotation

import (
	"fmt"
	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/replay"
	"github.com/watertreestar/authz-sdk/sdkerr"
	"strings"
	"time"
)

const SchemaVersion uint32 = 1

type MaterialKind string
type Phase string
type EffectType string

const (
	MaterialSigningKey MaterialKind = "signing_key"
	MaterialPepper     MaterialKind = "pepper"
	MaterialDigestKey  MaterialKind = "digest_key"
)
const (
	PhaseScheduled  Phase = "scheduled"
	PhasePreparing  Phase = "preparing"
	PhaseActivating Phase = "activating"
	PhaseMigrating  Phase = "migrating"
	PhaseRetaining  Phase = "retaining"
	PhaseCompleted  Phase = "completed"
	PhaseFailed     Phase = "failed"
	PhaseCancelled  Phase = "cancelled"
)
const (
	EffectPrepareMaterial   EffectType = "prepare_material"
	EffectActivateMaterial  EffectType = "activate_material"
	EffectMigrateBatch      EffectType = "migrate_batch"
	EffectRetainOldMaterial EffectType = "retain_old_material"
	EffectRetireOldMaterial EffectType = "retire_old_material"
	EffectEmergencyRevoke   EffectType = "emergency_revoke"
)

type Plan struct {
	ID              string       `json:"id"`
	TenantID        string       `json:"tenant_id,omitempty"`
	Issuer          string       `json:"issuer,omitempty"`
	Kind            MaterialKind `json:"kind"`
	Phase           Phase        `json:"phase"`
	NewKeyID        string       `json:"new_key_id,omitempty"`
	OldKeyIDs       []string     `json:"old_key_ids,omitempty"`
	ScheduledAt     time.Time    `json:"scheduled_at"`
	RetainUntil     time.Time    `json:"retain_until"`
	TotalRecords    uint64       `json:"total_records"`
	MigratedRecords uint64       `json:"migrated_records"`
	FailedRecords   uint64       `json:"failed_records"`
	RetryCount      uint32       `json:"retry_count"`
	FailureReason   string       `json:"failure_reason,omitempty"`
	Version         uint64       `json:"version"`
	UpdatedAt       time.Time    `json:"updated_at"`
}
type State struct {
	Version uint64 `json:"version"`
	Plans   []Plan `json:"plans,omitempty"`
}

func (s State) Clone() State {
	o := s
	o.Plans = append([]Plan(nil), s.Plans...)
	for i := range o.Plans {
		o.Plans[i].OldKeyIDs = append([]string(nil), o.Plans[i].OldKeyIDs...)
	}
	return o
}

type Effect struct {
	SchemaVersion uint32       `json:"schema_version"`
	EffectID      string       `json:"effect_id"`
	Type          EffectType   `json:"type"`
	PlanID        string       `json:"plan_id"`
	PlanVersion   uint64       `json:"plan_version"`
	StateVersion  uint64       `json:"state_version"`
	Kind          MaterialKind `json:"kind"`
	NewKeyID      string       `json:"new_key_id,omitempty"`
	OldKeyIDs     []string     `json:"old_key_ids,omitempty"`
	BatchSize     uint64       `json:"batch_size,omitempty"`
}

type EffectProof struct {
	SchemaVersion   uint32       `json:"schema_version"`
	EffectID        string       `json:"effect_id"`
	Type            EffectType   `json:"type"`
	PlanID          string       `json:"plan_id"`
	PlanVersion     uint64       `json:"plan_version"`
	StateVersion    uint64       `json:"state_version"`
	Kind            MaterialKind `json:"kind"`
	ExecutionID     string       `json:"execution_id"`
	ProviderID      string       `json:"provider_id"`
	ProviderVersion string       `json:"provider_version"`
	CompletedAt     time.Time    `json:"completed_at"`
}

var (
	ErrInvalid      = sdkerr.New(sdkerr.CodeRotationInvalid, sdkerr.ClassInvalidArgument, "invalid rotation operation")
	ErrNotFound     = sdkerr.New(sdkerr.CodeRotationInvalid, sdkerr.ClassNotFound, "rotation plan not found")
	ErrInvalidProof = sdkerr.New(sdkerr.CodeEffectProofInvalid, sdkerr.ClassFailedPrecondition, "invalid rotation effect proof")
)

type Machine struct{ now func() time.Time }
type Option func(*Machine)

func WithClock(c func() time.Time) Option {
	return func(m *Machine) {
		if c != nil {
			m.now = c
		}
	}
}
func NewMachine(options ...Option) *Machine {
	m := &Machine{now: time.Now}
	for _, o := range options {
		if o != nil {
			o(m)
		}
	}
	return m
}
func (m *Machine) Schedule(s State, p Plan, actor string) (State, []audit.Event, error) {
	p.ID, p.TenantID, p.Issuer = strings.TrimSpace(p.ID), strings.TrimSpace(p.TenantID), strings.TrimSpace(p.Issuer)
	if p.ID == "" || !validKind(p.Kind) || p.ScheduledAt.IsZero() || !p.ScheduledAt.Before(p.RetainUntil) || index(s, p.ID) >= 0 {
		return s, nil, ErrInvalid
	}
	p.Phase = PhaseScheduled
	p.Version = 1
	p.UpdatedAt = m.now()
	p.NewKeyID = ""
	p.OldKeyIDs = nil
	p.MigratedRecords = 0
	p.FailedRecords = 0
	n := s.Clone()
	n.Version++
	n.Plans = append(n.Plans, p)
	return n, []audit.Event{m.event("rotation.scheduled", p, actor, n.Version)}, nil
}
func (m *Machine) Begin(s State, id, actor string) (State, []Effect, []audit.Event, error) {
	i := index(s, id)
	if i < 0 {
		return s, nil, nil, ErrNotFound
	}
	if s.Plans[i].Phase != PhaseScheduled || m.now().Before(s.Plans[i].ScheduledAt) {
		return s, nil, nil, ErrInvalid
	}
	n, e, _ := m.set(s, i, PhasePreparing, "rotation.preparation_started", actor)
	return n, []Effect{bindEffect(n, n.Plans[i], Effect{Type: EffectPrepareMaterial})}, e, nil
}
func (m *Machine) Prepared(s State, id, newKeyID string, oldKeyIDs []string, actor string) (State, []Effect, []audit.Event, error) {
	i := index(s, id)
	newKeyID = strings.TrimSpace(newKeyID)
	oldKeyIDs = unique(oldKeyIDs)
	if i < 0 {
		return s, nil, nil, ErrNotFound
	}
	if s.Plans[i].Phase != PhasePreparing || newKeyID == "" || len(oldKeyIDs) == 0 || contains(oldKeyIDs, newKeyID) {
		return s, nil, nil, ErrInvalid
	}
	n, e, _ := m.set(s, i, PhaseActivating, "rotation.material_prepared", actor)
	n.Plans[i].NewKeyID = newKeyID
	n.Plans[i].OldKeyIDs = oldKeyIDs
	return n, []Effect{bindEffect(n, n.Plans[i], Effect{Type: EffectActivateMaterial, NewKeyID: newKeyID, OldKeyIDs: append([]string(nil), oldKeyIDs...)})}, e, nil
}
func (m *Machine) Activated(s State, id, actor string) (State, []Effect, []audit.Event, error) {
	i := index(s, id)
	if i < 0 {
		return s, nil, nil, ErrNotFound
	}
	if s.Plans[i].Phase != PhaseActivating {
		return s, nil, nil, ErrInvalid
	}
	phase := PhaseMigrating
	if s.Plans[i].TotalRecords == 0 {
		phase = PhaseRetaining
	}
	n, e, _ := m.set(s, i, phase, "rotation.material_activated", actor)
	effects := []Effect{bindEffect(n, n.Plans[i], Effect{Type: EffectRetainOldMaterial, NewKeyID: n.Plans[i].NewKeyID, OldKeyIDs: append([]string(nil), n.Plans[i].OldKeyIDs...)})}
	if phase == PhaseMigrating {
		effects = append(effects, bindEffect(n, n.Plans[i], Effect{Type: EffectMigrateBatch, NewKeyID: n.Plans[i].NewKeyID}))
	}
	return n, effects, e, nil
}
func (m *Machine) RecordMigration(s State, id string, migrated, failed uint64, nextBatch uint64, actor string) (State, []Effect, []audit.Event, error) {
	i := index(s, id)
	if i < 0 {
		return s, nil, nil, ErrNotFound
	}
	p := s.Plans[i]
	if p.Phase != PhaseMigrating || migrated+failed == 0 || p.MigratedRecords+p.FailedRecords+migrated+failed > p.TotalRecords {
		return s, nil, nil, ErrInvalid
	}
	n := s.Clone()
	n.Version++
	n.Plans[i].MigratedRecords += migrated
	n.Plans[i].FailedRecords += failed
	n.Plans[i].Version++
	n.Plans[i].UpdatedAt = m.now()
	action := "rotation.migration_progress"
	var effects []Effect
	if n.Plans[i].MigratedRecords+n.Plans[i].FailedRecords == n.Plans[i].TotalRecords {
		n.Plans[i].Phase = PhaseRetaining
		action = "rotation.migration_finished"
	} else {
		effects = []Effect{bindEffect(n, n.Plans[i], Effect{Type: EffectMigrateBatch, NewKeyID: p.NewKeyID, BatchSize: nextBatch})}
	}
	return n, effects, []audit.Event{m.event(action, n.Plans[i], actor, n.Version)}, nil
}
func (m *Machine) Complete(s State, id, actor string) (State, []Effect, []audit.Event, error) {
	i := index(s, id)
	if i < 0 {
		return s, nil, nil, ErrNotFound
	}
	p := s.Plans[i]
	if p.Phase != PhaseRetaining || m.now().Before(p.RetainUntil) {
		return s, nil, nil, ErrInvalid
	}
	n, e, _ := m.set(s, i, PhaseCompleted, "rotation.completed", actor)
	return n, []Effect{bindEffect(n, n.Plans[i], Effect{Type: EffectRetireOldMaterial, OldKeyIDs: append([]string(nil), p.OldKeyIDs...)})}, e, nil
}
func (m *Machine) Fail(s State, id, reason, actor string) (State, []audit.Event, error) {
	i := index(s, id)
	if i < 0 {
		return s, nil, ErrNotFound
	}
	if s.Plans[i].Phase == PhaseCompleted || s.Plans[i].Phase == PhaseCancelled {
		return s, nil, ErrInvalid
	}
	n, e, _ := m.set(s, i, PhaseFailed, "rotation.failed", actor)
	n.Plans[i].FailureReason = strings.TrimSpace(reason)
	return n, e, nil
}
func (m *Machine) Retry(s State, id, actor string) (State, []Effect, []audit.Event, error) {
	i := index(s, id)
	if i < 0 {
		return s, nil, nil, ErrNotFound
	}
	if s.Plans[i].Phase != PhaseFailed {
		return s, nil, nil, ErrInvalid
	}
	n, e, _ := m.set(s, i, PhasePreparing, "rotation.retry_started", actor)
	n.Plans[i].RetryCount++
	n.Plans[i].FailureReason = ""
	return n, []Effect{bindEffect(n, n.Plans[i], Effect{Type: EffectPrepareMaterial})}, e, nil
}
func (m *Machine) Cancel(s State, id, actor string) (State, []audit.Event, error) {
	i := index(s, id)
	if i < 0 {
		return s, nil, ErrNotFound
	}
	if s.Plans[i].Phase == PhaseCompleted || s.Plans[i].Phase == PhaseCancelled || s.Plans[i].Phase == PhaseActivating || s.Plans[i].Phase == PhaseMigrating || s.Plans[i].Phase == PhaseRetaining {
		return s, nil, ErrInvalid
	}
	return m.set(s, i, PhaseCancelled, "rotation.cancelled", actor)
}
func (m *Machine) EmergencyRevoke(s State, id string, oldIDs []string, actor string) (State, []Effect, []audit.Event, error) {
	i := index(s, id)
	if i < 0 {
		return s, nil, nil, ErrNotFound
	}
	oldIDs = unique(oldIDs)
	if len(oldIDs) == 0 || !subset(oldIDs, s.Plans[i].OldKeyIDs) {
		return s, nil, nil, ErrInvalid
	}
	p := s.Plans[i]
	return s, []Effect{bindEffect(s, p, Effect{Type: EffectEmergencyRevoke, OldKeyIDs: oldIDs})}, []audit.Event{m.event("rotation.emergency_revoke_planned", p, actor, s.Version)}, nil
}

func bindEffect(state State, plan Plan, effect Effect) Effect {
	effect.SchemaVersion = SchemaVersion
	effect.PlanID = plan.ID
	effect.PlanVersion = plan.Version
	effect.StateVersion = state.Version
	effect.Kind = plan.Kind
	key, _ := replay.Key(plan.ID, fmt.Sprintf("%d", plan.Version), fmt.Sprintf("%d", state.Version), string(effect.Type))
	effect.EffectID = "rotation_" + key
	return effect
}

func (effect Effect) Validate() error {
	if effect.SchemaVersion != SchemaVersion || !validText(effect.EffectID) || !validText(effect.PlanID) || effect.PlanVersion == 0 || effect.StateVersion == 0 || !validKind(effect.Kind) || !validEffectType(effect.Type) {
		return ErrInvalid
	}
	key, err := replay.Key(effect.PlanID, fmt.Sprintf("%d", effect.PlanVersion), fmt.Sprintf("%d", effect.StateVersion), string(effect.Type))
	if err != nil || effect.EffectID != "rotation_"+key {
		return ErrInvalid
	}
	return nil
}

func NewEffectProof(effect Effect, executionID, providerID, providerVersion string, completedAt time.Time) (EffectProof, error) {
	proof := EffectProof{SchemaVersion: SchemaVersion, EffectID: effect.EffectID, Type: effect.Type, PlanID: effect.PlanID, PlanVersion: effect.PlanVersion, StateVersion: effect.StateVersion, Kind: effect.Kind, ExecutionID: executionID, ProviderID: providerID, ProviderVersion: providerVersion, CompletedAt: completedAt}
	if err := ValidateEffectProof(effect, proof); err != nil {
		return EffectProof{}, err
	}
	return proof, nil
}

func ValidateEffectProof(effect Effect, proof EffectProof) error {
	if effect.Validate() != nil || proof.SchemaVersion != SchemaVersion || effect.EffectID != proof.EffectID || effect.Type != proof.Type || effect.PlanID != proof.PlanID || effect.PlanVersion != proof.PlanVersion || effect.StateVersion != proof.StateVersion || effect.Kind != proof.Kind || !validText(proof.ExecutionID) || !validText(proof.ProviderID) || !validText(proof.ProviderVersion) || proof.CompletedAt.IsZero() {
		return ErrInvalidProof
	}
	return nil
}
func (m *Machine) set(s State, i int, phase Phase, action, actor string) (State, []audit.Event, error) {
	n := s.Clone()
	n.Version++
	n.Plans[i].Phase = phase
	n.Plans[i].Version++
	n.Plans[i].UpdatedAt = m.now()
	return n, []audit.Event{m.event(action, n.Plans[i], actor, n.Version)}, nil
}
func (m *Machine) event(action string, p Plan, actor string, v uint64) audit.Event {
	return audit.Event{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryKey, Action: action, Outcome: audit.OutcomeSuccess, TenantID: p.TenantID, Actor: audit.Identity{ID: actor, TenantID: p.TenantID}, Resource: audit.Resource{Type: string(p.Kind), ID: p.ID, TenantID: p.TenantID}, StateVersion: v, At: m.now()}
}
func validKind(k MaterialKind) bool {
	return k == MaterialSigningKey || k == MaterialPepper || k == MaterialDigestKey
}
func validEffectType(value EffectType) bool {
	switch value {
	case EffectPrepareMaterial, EffectActivateMaterial, EffectMigrateBatch, EffectRetainOldMaterial, EffectRetireOldMaterial, EffectEmergencyRevoke:
		return true
	default:
		return false
	}
}
func validText(value string) bool {
	trimmed := strings.TrimSpace(value)
	return value == trimmed && value != "" && len(value) <= 256 && !strings.ContainsAny(value, "\x00\r\n")
}
func index(s State, id string) int {
	for i := range s.Plans {
		if s.Plans[i].ID == strings.TrimSpace(id) {
			return i
		}
	}
	return -1
}
func unique(v []string) []string {
	o := []string{}
	for _, x := range v {
		x = strings.TrimSpace(x)
		if x != "" && !contains(o, x) {
			o = append(o, x)
		}
	}
	return o
}
func contains(v []string, x string) bool {
	for _, y := range v {
		if y == x {
			return true
		}
	}
	return false
}
func subset(v, a []string) bool {
	for _, x := range v {
		if !contains(a, x) {
			return false
		}
	}
	return true
}
