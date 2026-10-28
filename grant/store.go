package grant

import (
	"context"
	"time"
)

// PermissionExpander expands direct permissions through Registry dependencies.
type PermissionExpander interface {
	Expand(codes ...string) ([]string, error)
}

type Role struct {
	ID          string
	TenantID    string
	Name        string
	Description string
	ParentIDs   []string
}

type RolePermission struct {
	TenantID   string
	RoleID     string
	Permission string
}

type SubjectRole struct {
	TenantID    string
	SubjectType string
	SubjectID   string
	RoleID      string
}

type SubjectGrant struct {
	TenantID    string
	SubjectType string
	SubjectID   string
	Permission  string
}

type AppGrant struct {
	ID               string
	ProviderTenantID string
	ProviderAppID    string
	ConsumerTenantID string
	ConsumerAppID    string
	Permissions      []string
	Audiences        []string
	ExpiresAt        time.Time
	Status           string
	Enabled          bool
}

// Store holds direct business grants. Implementations must enforce tenant isolation.
type Store interface {
	PutRole(ctx context.Context, role Role) error
	DeleteRole(ctx context.Context, tenantID, roleID string) error
	AttachPermission(ctx context.Context, assignment RolePermission) error
	AssignRole(ctx context.Context, assignment SubjectRole) error
	GrantSubject(ctx context.Context, grant SubjectGrant) error
	EffectivePermissions(ctx context.Context, tenantID, subjectType, subjectID string, expander PermissionExpander) ([]string, error)
}
