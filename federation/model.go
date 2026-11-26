// Package federation models external identity trust, claim mapping and account
// provisioning as persistence-neutral state transitions.
package federation

import (
	"github.com/watertreestar/authz-sdk/challenge"
	"maps"
	"slices"
	"time"
)

type ProviderKind string
type IdentityStatus string
type ProvisioningMode string
type RequestStatus string
type InviteStatus string
type LinkPolicy string
type AccountMutationKind string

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
	RequestApplying  RequestStatus = "applying"
	RequestDenied    RequestStatus = "denied"
	RequestCompleted RequestStatus = "completed"
	RequestExpired   RequestStatus = "expired"

	InvitePending  InviteStatus = "pending"
	InviteConsumed InviteStatus = "consumed"
	InviteRevoked  InviteStatus = "revoked"
	InviteExpired  InviteStatus = "expired"

	LinkStrict         LinkPolicy = "strict"
	LinkVerifiedEmail  LinkPolicy = "verified_email"
	LinkManualApproval LinkPolicy = "manual_approval"

	MutationLink  AccountMutationKind = "link"
	MutationMerge AccountMutationKind = "merge"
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
	LinkPolicy       LinkPolicy       `json:"link_policy"`
	OIDC             *OIDCTrust       `json:"oidc,omitempty"`
	SAML             *SAMLTrust       `json:"saml,omitempty"`
	ClaimMapping     ClaimMapping     `json:"claim_mapping"`
	Version          uint64           `json:"version"`
	CreatedAt        time.Time        `json:"created_at"`
	UpdatedAt        time.Time        `json:"updated_at"`
}

type OIDCTrust struct {
	ClientID          string   `json:"client_id"`
	ExpectedAudiences []string `json:"expected_audiences"`
	RedirectURI       string   `json:"redirect_uri"`
	AllowedAlgorithms []string `json:"allowed_algorithms"`
}

type SAMLTrust struct {
	EntityID          string   `json:"entity_id"`
	Audiences         []string `json:"audiences"`
	CallbackID        string   `json:"callback_id"`
	AllowedAlgorithms []string `json:"allowed_algorithms"`
}

// ValidatedAssertion is supplied only after the host has verified the OIDC or
// SAML signature, audience, nonce and protocol-specific replay protections.
type ValidatedAssertion struct {
	ProviderID        string              `json:"provider_id"`
	Issuer            string              `json:"issuer"`
	Audiences         []string            `json:"audiences"`
	Algorithm         string              `json:"algorithm"`
	Nonce             string              `json:"nonce,omitempty"`
	InResponseTo      string              `json:"in_response_to,omitempty"`
	ReplayID          string              `json:"replay_id"`
	VerificationID    string              `json:"verification_id"`
	SignatureVerified bool                `json:"signature_verified"`
	ReplayVerified    bool                `json:"replay_verified"`
	EmailVerified     bool                `json:"email_verified"`
	Claims            map[string][]string `json:"claims"`
	AuthenticatedAt   time.Time           `json:"authenticated_at"`
	VerifiedAt        time.Time           `json:"verified_at"`
	ChallengeProof    challenge.Proof     `json:"challenge_proof"`
}

type MappedIdentity struct {
	Issuer          string              `json:"issuer"`
	Subject         string              `json:"subject"`
	Email           string              `json:"email,omitempty"`
	Phone           string              `json:"phone,omitempty"`
	DisplayName     string              `json:"display_name,omitempty"`
	Attributes      map[string]string   `json:"attributes,omitempty"`
	AttributeValues map[string][]string `json:"attribute_values,omitempty"`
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
	Version          uint64                   `json:"version"`
	Providers        []Provider               `json:"providers,omitempty"`
	Identities       []FederatedIdentity      `json:"identities,omitempty"`
	Invitations      []Invitation             `json:"invitations,omitempty"`
	Requests         []ProvisioningRequest    `json:"requests,omitempty"`
	AccountMutations []AccountMutationRequest `json:"account_mutations,omitempty"`
}

func (s State) Clone() State {
	out := s
	out.Providers = slices.Clone(s.Providers)
	for i := range out.Providers {
		out.Providers[i].ClaimMapping.Attributes = maps.Clone(out.Providers[i].ClaimMapping.Attributes)
		if out.Providers[i].OIDC != nil {
			copy := *out.Providers[i].OIDC
			copy.ExpectedAudiences = slices.Clone(copy.ExpectedAudiences)
			copy.AllowedAlgorithms = slices.Clone(copy.AllowedAlgorithms)
			out.Providers[i].OIDC = &copy
		}
		if out.Providers[i].SAML != nil {
			copy := *out.Providers[i].SAML
			copy.Audiences = slices.Clone(copy.Audiences)
			copy.AllowedAlgorithms = slices.Clone(copy.AllowedAlgorithms)
			out.Providers[i].SAML = &copy
		}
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
	out.AccountMutations = slices.Clone(s.AccountMutations)
	return out
}

type EffectType string

const (
	EffectCreateAccount  EffectType = "create_account"
	EffectBindIdentity   EffectType = "bind_identity"
	EffectRevokeSessions EffectType = "revoke_identity_sessions"
	EffectRevokeTokens   EffectType = "revoke_account_tokens"
	EffectRevokeBindings EffectType = "revoke_identity_bindings"
	EffectLinkIdentity   EffectType = "link_identity"
	EffectMergeAccounts  EffectType = "merge_accounts"
)

type Effect struct {
	Type            EffectType        `json:"type"`
	TenantID        string            `json:"tenant_id"`
	AppID           string            `json:"app_id,omitempty"`
	RequestID       string            `json:"request_id,omitempty"`
	AccountID       string            `json:"account_id,omitempty"`
	SourceAccountID string            `json:"source_account_id,omitempty"`
	TargetAccountID string            `json:"target_account_id,omitempty"`
	IdentityID      string            `json:"identity_id,omitempty"`
	BindingID       string            `json:"binding_id,omitempty"`
	Attributes      map[string]string `json:"attributes,omitempty"`
}

type AccountMutationRequest struct {
	ID              string              `json:"id"`
	TenantID        string              `json:"tenant_id"`
	ProviderID      string              `json:"provider_id,omitempty"`
	IdentityID      string              `json:"identity_id,omitempty"`
	Issuer          string              `json:"issuer,omitempty"`
	Subject         string              `json:"subject,omitempty"`
	SourceAccountID string              `json:"source_account_id,omitempty"`
	TargetAccountID string              `json:"target_account_id"`
	Kind            AccountMutationKind `json:"kind"`
	Status          RequestStatus       `json:"status"`
	ExpiresAt       time.Time           `json:"expires_at"`
	CreatedAt       time.Time           `json:"created_at"`
	UpdatedAt       time.Time           `json:"updated_at"`
	Version         uint64              `json:"version"`
}

type AccountMutationProof struct {
	RequestID       string
	TenantID        string
	Kind            AccountMutationKind
	SourceAccountID string
	TargetAccountID string
	IdentityID      string
	PreviousVersion uint64
	NewVersion      uint64
	CompletedAt     time.Time
}

type BeginLinkInput struct {
	RequestID           string
	IdentityID          string
	ProviderID          string
	TargetAccountID     string
	TargetVerifiedEmail string
	Assertion           ValidatedAssertion
	ExpiresAt           time.Time
}
