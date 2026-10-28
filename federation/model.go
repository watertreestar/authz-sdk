// Package federation models external identity trust, claim mapping and account
// provisioning as persistence-neutral state transitions.
package federation

import (
	"maps"
	"slices"
	"time"
)

type ProviderKind string
type IdentityStatus string
type ProvisioningMode string
type RequestStatus string
type InviteStatus string

const (
	ProviderOIDC ProviderKind = "oidc"
	ProviderSAML ProviderKind = "saml"

	IdentityActive   IdentityStatus = "active"
	IdentityDisabled IdentityStatus = "disabled"

	ProvisioningDisabled ProvisioningMode = "disabled"
	ProvisioningJIT      ProvisioningMode = "jit"
	ProvisioningApproval ProvisioningMode = "approval"
	ProvisioningInvite   ProvisioningMode = "invite"

	RequestPending   RequestStatus = "pending"
	RequestApproved  RequestStatus = "approved"
	RequestDenied    RequestStatus = "denied"
	RequestCompleted RequestStatus = "completed"
	RequestExpired   RequestStatus = "expired"

	InvitePending  InviteStatus = "pending"
	InviteConsumed InviteStatus = "consumed"
	InviteRevoked  InviteStatus = "revoked"
	InviteExpired  InviteStatus = "expired"
)

// ClaimMapping names trusted assertion claims. Authorization claims are kept
// as attributes and never become local roles automatically.
type ClaimMapping struct {
	Subject     string            `json:"subject"`
	Email       string            `json:"email,omitempty"`
	Phone       string            `json:"phone,omitempty"`
	DisplayName string            `json:"display_name,omitempty"`
	Attributes  map[string]string `json:"attributes,omitempty"` // local name -> source claim
}

type Provider struct {
	ID               string           `json:"id"`
	TenantID         string           `json:"tenant_id"`
	AppID            string           `json:"app_id,omitempty"`
	Kind             ProviderKind     `json:"kind"`
	Issuer           string           `json:"issuer"`
	Enabled          bool             `json:"enabled"`
	ProvisioningMode ProvisioningMode `json:"provisioning_mode"`
	ClaimMapping     ClaimMapping     `json:"claim_mapping"`
	Version          uint64           `json:"version"`
	CreatedAt        time.Time        `json:"created_at"`
	UpdatedAt        time.Time        `json:"updated_at"`
}

// ValidatedAssertion is supplied only after the host has verified the OIDC or
// SAML signature, audience, nonce and protocol-specific replay protections.
type ValidatedAssertion struct {
	ProviderID      string              `json:"provider_id"`
	Issuer          string              `json:"issuer"`
	Claims          map[string][]string `json:"claims"`
	AuthenticatedAt time.Time           `json:"authenticated_at"`
}

type MappedIdentity struct {
	Issuer      string            `json:"issuer"`
	Subject     string            `json:"subject"`
	Email       string            `json:"email,omitempty"`
	Phone       string            `json:"phone,omitempty"`
	DisplayName string            `json:"display_name,omitempty"`
	Attributes  map[string]string `json:"attributes,omitempty"`
}

type FederatedIdentity struct {
	ID          string            `json:"id"`
	TenantID    string            `json:"tenant_id"`
	AppID       string            `json:"app_id,omitempty"`
	AccountID   string            `json:"account_id"`
	ProviderID  string            `json:"provider_id"`
	Issuer      string            `json:"issuer"`
	Subject     string            `json:"subject"`
	Status      IdentityStatus    `json:"status"`
	Attributes  map[string]string `json:"attributes,omitempty"`
	LinkedAt    time.Time         `json:"linked_at"`
	LastLoginAt time.Time         `json:"last_login_at"`
	Version     uint64            `json:"version"`
}

type Invitation struct {
	ID         string       `json:"id"`
	TenantID   string       `json:"tenant_id"`
	AppID      string       `json:"app_id,omitempty"`
	ProviderID string       `json:"provider_id"`
	Issuer     string       `json:"issuer"`
	Subject    string       `json:"subject"`
	Status     InviteStatus `json:"status"`
	ExpiresAt  time.Time    `json:"expires_at"`
	CreatedBy  string       `json:"created_by,omitempty"`
	ConsumedAt time.Time    `json:"consumed_at,omitempty"`
}

type ProvisioningRequest struct {
	ID          string            `json:"id"`
	TenantID    string            `json:"tenant_id"`
	AppID       string            `json:"app_id,omitempty"`
	ProviderID  string            `json:"provider_id"`
	IdentityID  string            `json:"identity_id"`
	BindingID   string            `json:"binding_id"`
	AccountID   string            `json:"account_id,omitempty"`
	Issuer      string            `json:"issuer"`
	Subject     string            `json:"subject"`
	Attributes  map[string]string `json:"attributes,omitempty"`
	Status      RequestStatus     `json:"status"`
	ExpiresAt   time.Time         `json:"expires_at"`
	DecidedBy   string            `json:"decided_by,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
	CompletedAt time.Time         `json:"completed_at,omitempty"`
}

type State struct {
	Version     uint64                `json:"version"`
	Providers   []Provider            `json:"providers,omitempty"`
	Identities  []FederatedIdentity   `json:"identities,omitempty"`
	Invitations []Invitation          `json:"invitations,omitempty"`
	Requests    []ProvisioningRequest `json:"requests,omitempty"`
}

func (s State) Clone() State {
	out := s
	out.Providers = slices.Clone(s.Providers)
	for i := range out.Providers {
		out.Providers[i].ClaimMapping.Attributes = maps.Clone(out.Providers[i].ClaimMapping.Attributes)
	}
	out.Identities = slices.Clone(s.Identities)
	for i := range out.Identities {
		out.Identities[i].Attributes = maps.Clone(out.Identities[i].Attributes)
	}
	out.Invitations = slices.Clone(s.Invitations)
	out.Requests = slices.Clone(s.Requests)
	for i := range out.Requests {
		out.Requests[i].Attributes = maps.Clone(out.Requests[i].Attributes)
	}
	return out
}

type EffectType string

const (
	EffectCreateAccount  EffectType = "create_account"
	EffectBindIdentity   EffectType = "bind_identity"
	EffectRevokeSessions EffectType = "revoke_identity_sessions"
)

type Effect struct {
	Type       EffectType        `json:"type"`
	TenantID   string            `json:"tenant_id"`
	AppID      string            `json:"app_id,omitempty"`
	RequestID  string            `json:"request_id,omitempty"`
	AccountID  string            `json:"account_id,omitempty"`
	IdentityID string            `json:"identity_id,omitempty"`
	BindingID  string            `json:"binding_id,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
}
