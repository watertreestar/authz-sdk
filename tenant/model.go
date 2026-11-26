// Package tenant contains the pure multi-tenant authorization domain model.
// It performs no persistence, networking, credential handling, or token issuance.
package tenant

import (
	"time"

	authorization "github.com/watertreestar/authz-sdk/authz"
)

type Status string

const (
	StatusActive    Status = "active"
	StatusSuspended Status = "suspended"
	StatusDeleted   Status = "deleted"
)

type Tenant struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Status          Status    `json:"status"`
	EntitledModules []string  `json:"entitled_modules,omitempty"`
	CreatedAt       time.Time `json:"created_at,omitempty"`
}

type Project struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	Name      string    `json:"name"`
	Status    Status    `json:"status"`
	CreatedAt time.Time `json:"created_at,omitempty"`
}

type Effect string

const (
	EffectAllow  Effect = "allow"
	EffectDeny   Effect = "deny"
	EffectModify Effect = "modify"
)

type ConditionOperator string

const (
	ConditionEqual     ConditionOperator = "eq"
	ConditionNotEqual  ConditionOperator = "ne"
	ConditionIn        ConditionOperator = "in"
	ConditionNotIn     ConditionOperator = "nin"
	ConditionPrefix    ConditionOperator = "prefix"
	ConditionNotPrefix ConditionOperator = "nprefix"
)

// Condition evaluates one attribute. Conditions within a Policy use AND semantics.
type Condition struct {
	Attribute string            `json:"attribute"`
	Operator  ConditionOperator `json:"operator"`
	Values    []string          `json:"values"`
}

// Policy is a direct role rule. Feature permissions are unconditional allows;
// Policy is used for explicit deny and conditional or direct allow rules.
type Policy struct {
	Permission  string                     `json:"permission"`
	Effect      Effect                     `json:"effect"`
	Conditions  []Condition                `json:"conditions,omitempty"`
	Constraints []authorization.Constraint `json:"constraints,omitempty"`
	Reason      string                     `json:"reason,omitempty"`
}

type Role struct {
	ID          string    `json:"id"`
	TenantID    string    `json:"tenant_id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	ParentIDs   []string  `json:"parent_ids,omitempty"`
	Modules     []string  `json:"modules,omitempty"`
	Features    []string  `json:"features,omitempty"`
	Policies    []Policy  `json:"policies,omitempty"`
	CreatedAt   time.Time `json:"created_at,omitempty"`
}

// RoleAssignment has tenant scope when ProjectID is empty, otherwise project scope.
type RoleAssignment struct {
	TenantID    string    `json:"tenant_id"`
	ProjectID   string    `json:"project_id,omitempty"`
	SubjectType string    `json:"subject_type"`
	SubjectID   string    `json:"subject_id"`
	RoleID      string    `json:"role_id"`
	GrantedBy   string    `json:"granted_by,omitempty"`
	GrantedAt   time.Time `json:"granted_at,omitempty"`
	ExpiresAt   time.Time `json:"expires_at,omitempty"`
}

func (a RoleAssignment) Expired(now time.Time) bool {
	return !a.ExpiresAt.IsZero() && !now.Before(a.ExpiresAt)
}

// Event describes a successful state transition. The host decides whether and how to persist it.
type Event struct {
	Type          string              `json:"type"`
	TenantID      string              `json:"tenant_id,omitempty"`
	AggregateType string              `json:"aggregate_type"`
	AggregateID   string              `json:"aggregate_id"`
	ActorID       string              `json:"actor_id,omitempty"`
	At            time.Time           `json:"at"`
	Data          map[string][]string `json:"data,omitempty"`
}

type EffectiveRole struct {
	TenantID    string   `json:"tenant_id"`
	RoleID      string   `json:"role_id"`
	Roles       []string `json:"roles"`
	Modules     []string `json:"modules"`
	Features    []string `json:"features"`
	Permissions []string `json:"permissions"`
	Policies    []Policy `json:"policies"`
}

type EffectiveSubject struct {
	TenantID    string   `json:"tenant_id"`
	ProjectID   string   `json:"project_id,omitempty"`
	SubjectType string   `json:"subject_type"`
	SubjectID   string   `json:"subject_id"`
	Roles       []string `json:"roles"`
	Modules     []string `json:"modules"`
	Features    []string `json:"features"`
	Permissions []string `json:"permissions"`
	Policies    []Policy `json:"policies"`
}
