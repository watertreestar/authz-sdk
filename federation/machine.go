package federation

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/challenge"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

var (
	ErrInvalid     = sdkerr.New(sdkerr.CodeFederationInvalid, sdkerr.ClassInvalidArgument, "invalid federation state")
	ErrNotFound    = sdkerr.New(sdkerr.CodeFederationNotFound, sdkerr.ClassNotFound, "federation aggregate not found")
	ErrConflict    = sdkerr.New(sdkerr.CodeFederationConflict, sdkerr.ClassConflict, "federation aggregate conflict")
	ErrDenied      = sdkerr.New(sdkerr.CodeProvisioningDenied, sdkerr.ClassPermissionDenied, "account provisioning denied")
	ErrExpired     = sdkerr.New(sdkerr.CodeProvisioningExpired, sdkerr.ClassFailedPrecondition, "account provisioning expired")
	ErrLinkInvalid = sdkerr.New(sdkerr.CodeFederationLinkInvalid, sdkerr.ClassFailedPrecondition, "federated account link or merge is invalid")
)

type Machine struct{ now func() time.Time }
type Option func(*Machine)

func WithClock(clock func() time.Time) Option {
	return func(m *Machine) {
		if clock != nil {
			m.now = clock
		}
	}
}
func NewMachine(options ...Option) *Machine {
	m := &Machine{now: time.Now}
	for _, option := range options {
		if option != nil {
			option(m)
		}
	}
	return m
}

func (m *Machine) RegisterProvider(state State, provider Provider, actor string) (State, []audit.Event, error) {
	now := m.now()
	provider.ID, provider.TenantID, provider.AppID, provider.Issuer = trim(provider.ID), trim(provider.TenantID), trim(provider.AppID), trim(provider.Issuer)
	provider.ClaimMapping.Subject = trim(provider.ClaimMapping.Subject)
	provider = normalizeProvider(provider)
	if provider.ID == "" || provider.TenantID == "" || provider.Issuer == "" || provider.ClaimMapping.Subject == "" || !validKind(provider.Kind) || !validMode(provider.ProvisioningMode) || !validLinkPolicy(provider.LinkPolicy) || !validProviderTrust(provider) || !validClaimMapping(provider.ClaimMapping) {
		return state, nil, ErrInvalid
	}
	for _, current := range state.Providers {
		if current.ID == provider.ID || (current.TenantID == provider.TenantID && current.AppID == provider.AppID && current.Issuer == provider.Issuer) {
			return state, nil, ErrConflict
		}
	}
	provider.Enabled, provider.Version, provider.CreatedAt, provider.UpdatedAt = true, 1, now, now
	next := state.Clone()
	next.Version++
	next.Providers = append(next.Providers, provider)
	sort.Slice(next.Providers, func(i, j int) bool { return next.Providers[i].ID < next.Providers[j].ID })
	return next, []audit.Event{event("federation.provider_registered", provider.TenantID, provider.AppID, actor, provider.ID, now, next.Version)}, nil
}

func (m *Machine) SetProviderEnabled(state State, providerID string, enabled bool, actor string) (State, []audit.Event, error) {
	i := providerIndex(state, providerID)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	if state.Providers[i].Enabled == enabled {
		return state, nil, ErrInvalid
	}
	now := m.now()
	next := state.Clone()
	next.Version++
	next.Providers[i].Enabled = enabled
	next.Providers[i].Version++
	next.Providers[i].UpdatedAt = now
	return next, []audit.Event{event("federation.provider_status_changed", next.Providers[i].TenantID, next.Providers[i].AppID, actor, providerID, now, next.Version)}, nil
}

func MapClaims(provider Provider, assertion ValidatedAssertion) (MappedIdentity, error) {
	return MapClaimsAt(provider, assertion, assertion.VerifiedAt)
}

// MapClaimsAt additionally checks that the one-time challenge proof is still
// live at the caller's trusted time. State-machine methods always use their
// configured clock; MapClaims is retained for immediate pure projection.
func MapClaimsAt(provider Provider, assertion ValidatedAssertion, now time.Time) (MappedIdentity, error) {
	if !provider.Enabled || !validAssertionTrust(provider, assertion, now) {
		return MappedIdentity{}, ErrDenied
	}
	get := func(name string) string {
		values := assertion.Claims[trim(name)]
		if len(values) == 0 {
			return ""
		}
		return trim(values[0])
	}
	getAll := func(name string) []string {
		values := assertion.Claims[trim(name)]
		result := make([]string, 0, len(values))
		for _, value := range values {
			value = trim(value)
			if value != "" && !slices.Contains(result, value) {
				result = append(result, value)
			}
		}
		return result
	}
	subject := get(provider.ClaimMapping.Subject)
	if subject == "" {
		return MappedIdentity{}, fmt.Errorf("%w: subject claim is missing", ErrInvalid)
	}
	mapped := MappedIdentity{Issuer: provider.Issuer, Subject: subject, Email: get(provider.ClaimMapping.Email), Phone: get(provider.ClaimMapping.Phone), DisplayName: get(provider.ClaimMapping.DisplayName), Attributes: map[string]string{}, AttributeValues: map[string][]string{}}
	for local, source := range provider.ClaimMapping.Attributes {
		if values := getAll(source); len(values) != 0 {
			local = trim(local)
			mapped.Attributes[local] = values[0]
			mapped.AttributeValues[local] = values
		}
	}
	if len(mapped.Attributes) == 0 {
		mapped.Attributes = nil
		mapped.AttributeValues = nil
	}
	return mapped, nil
}

func (m *Machine) CreateInvitation(state State, invite Invitation, actor string) (State, []audit.Event, error) {
	invite.ID, invite.TenantID, invite.AppID, invite.ProviderID, invite.Issuer, invite.Subject = trim(invite.ID), trim(invite.TenantID), trim(invite.AppID), trim(invite.ProviderID), trim(invite.Issuer), trim(invite.Subject)
	provider, ok := providerByID(state, invite.ProviderID)
	if !ok || provider.TenantID != invite.TenantID || provider.AppID != invite.AppID || provider.Issuer != invite.Issuer {
		return state, nil, ErrInvalid
	}
	if invite.ID == "" || invite.Subject == "" || !m.now().Before(invite.ExpiresAt) {
		return state, nil, ErrInvalid
	}
	if invitationIndex(state, invite.ID) >= 0 {
		return state, nil, ErrConflict
	}
	invite.Status, invite.CreatedBy = InvitePending, actor
	next := state.Clone()
	next.Version++
	next.Invitations = append(next.Invitations, invite)
	return next, []audit.Event{event("federation.invitation_created", invite.TenantID, invite.AppID, actor, invite.ID, m.now(), next.Version)}, nil
}

func (m *Machine) RevokeInvitation(state State, inviteID, actor string) (State, []audit.Event, error) {
	i := invitationIndex(state, inviteID)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	if state.Invitations[i].Status != InvitePending {
		return state, nil, ErrInvalid
	}
	next := state.Clone()
	next.Version++
	next.Invitations[i].Status = InviteRevoked
	invite := next.Invitations[i]
	return next, []audit.Event{event("federation.invitation_revoked", invite.TenantID, invite.AppID, actor, invite.ID, m.now(), next.Version)}, nil
}

func (m *Machine) ExpireInvitation(state State, inviteID, actor string) (State, []audit.Event, error) {
	i := invitationIndex(state, inviteID)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	invite := state.Invitations[i]
	if invite.Status != InvitePending || m.now().Before(invite.ExpiresAt) {
		return state, nil, ErrInvalid
	}
	next := state.Clone()
	next.Version++
	next.Invitations[i].Status = InviteExpired
	return next, []audit.Event{event("federation.invitation_expired", invite.TenantID, invite.AppID, actor, invite.ID, m.now(), next.Version)}, nil
}

type BeginInput struct {
	RequestID, IdentityID, BindingID, ProviderID, InviteID string
	Assertion                                              ValidatedAssertion
	ExpiresAt                                              time.Time
}

func (m *Machine) BeginProvisioning(state State, input BeginInput, actor string) (State, ProvisioningRequest, []Effect, []audit.Event, error) {
	provider, ok := providerByID(state, trim(input.ProviderID))
	if !ok {
		return state, ProvisioningRequest{}, nil, nil, ErrNotFound
	}
	mapped, err := MapClaimsAt(provider, input.Assertion, m.now())
	if err != nil {
		return state, ProvisioningRequest{}, nil, nil, err
	}
	if input.Assertion.AuthenticatedAt.After(m.now()) {
		return state, ProvisioningRequest{}, nil, nil, ErrDenied
	}
	if existing, found := identityByKey(state, provider.TenantID, provider.AppID, mapped.Issuer, mapped.Subject); found {
		if existing.Status != IdentityActive {
			return state, ProvisioningRequest{}, nil, nil, ErrDenied
		}
		return state, ProvisioningRequest{TenantID: existing.TenantID, AppID: existing.AppID, ProviderID: existing.ProviderID, IdentityID: existing.ID, AccountID: existing.AccountID, Issuer: existing.Issuer, Subject: existing.Subject, Status: RequestCompleted}, nil, nil, nil
	}
	if trim(input.RequestID) == "" || trim(input.IdentityID) == "" || trim(input.BindingID) == "" || !m.now().Before(input.ExpiresAt) || requestIndex(state, input.RequestID) >= 0 {
		return state, ProvisioningRequest{}, nil, nil, ErrInvalid
	}
	status := RequestPending
	next := state.Clone()
	if provider.ProvisioningMode == ProvisioningDisabled {
		return state, ProvisioningRequest{}, nil, nil, ErrDenied
	}
	if provider.ProvisioningMode == ProvisioningJIT {
		status = RequestApproved
	}
	if provider.ProvisioningMode == ProvisioningInvite {
		i := invitationIndex(next, input.InviteID)
		if i < 0 {
			return state, ProvisioningRequest{}, nil, nil, ErrDenied
		}
		invite := next.Invitations[i]
		if invite.Status != InvitePending || !m.now().Before(invite.ExpiresAt) || invite.ProviderID != provider.ID || invite.Issuer != mapped.Issuer || invite.Subject != mapped.Subject {
			return state, ProvisioningRequest{}, nil, nil, ErrDenied
		}
		next.Invitations[i].Status, next.Invitations[i].ConsumedAt, status = InviteConsumed, m.now(), RequestApproved
	}
	request := ProvisioningRequest{ID: trim(input.RequestID), TenantID: provider.TenantID, AppID: provider.AppID, ProviderID: provider.ID, IdentityID: trim(input.IdentityID), BindingID: trim(input.BindingID), Issuer: mapped.Issuer, Subject: mapped.Subject, Attributes: mapped.Attributes, Status: status, ExpiresAt: input.ExpiresAt, CreatedAt: m.now()}
	next.Version++
	next.Requests = append(next.Requests, request)
	effects := approvalEffects(request)
	events := []audit.Event{event("federation.provisioning_started", request.TenantID, request.AppID, actor, request.ID, m.now(), next.Version)}
	return next, request, effects, events, nil
}

func (m *Machine) DecideProvisioning(state State, requestID string, approve bool, actor string) (State, []Effect, []audit.Event, error) {
	i := requestIndex(state, requestID)
	if i < 0 {
		return state, nil, nil, ErrNotFound
	}
	request := state.Requests[i]
	if request.Status != RequestPending {
		return state, nil, nil, ErrInvalid
	}
	if !m.now().Before(request.ExpiresAt) {
		next := state.Clone()
		next.Version++
		next.Requests[i].Status = RequestExpired
		return next, nil, []audit.Event{event("federation.provisioning_expired", request.TenantID, request.AppID, actor, request.ID, m.now(), next.Version)}, ErrExpired
	}
	next := state.Clone()
	next.Version++
	next.Requests[i].DecidedBy = actor
	if approve {
		next.Requests[i].Status = RequestApproved
	} else {
		next.Requests[i].Status = RequestDenied
	}
	effects := approvalEffects(next.Requests[i])
	action := "federation.provisioning_denied"
	if approve {
		action = "federation.provisioning_approved"
	}
	return next, effects, []audit.Event{event(action, request.TenantID, request.AppID, actor, request.ID, m.now(), next.Version)}, nil
}

func (m *Machine) ExpireProvisioning(state State, requestID, actor string) (State, []audit.Event, error) {
	i := requestIndex(state, requestID)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	request := state.Requests[i]
	if (request.Status != RequestPending && request.Status != RequestApproved) || m.now().Before(request.ExpiresAt) {
		return state, nil, ErrInvalid
	}
	next := state.Clone()
	next.Version++
	next.Requests[i].Status = RequestExpired
	return next, []audit.Event{event("federation.provisioning_expired", request.TenantID, request.AppID, actor, request.ID, m.now(), next.Version)}, nil
}

func (m *Machine) CompleteProvisioning(state State, requestID, accountID, actor string) (State, []audit.Event, error) {
	i := requestIndex(state, requestID)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	request := state.Requests[i]
	accountID = trim(accountID)
	if request.Status != RequestApproved || accountID == "" || !m.now().Before(request.ExpiresAt) {
		return state, nil, ErrInvalid
	}
	if _, found := identityByKey(state, request.TenantID, request.AppID, request.Issuer, request.Subject); found {
		return state, nil, ErrConflict
	}
	now := m.now()
	identity := FederatedIdentity{ID: request.IdentityID, TenantID: request.TenantID, AppID: request.AppID, AccountID: accountID, ProviderID: request.ProviderID, Issuer: request.Issuer, Subject: request.Subject, Status: IdentityActive, Attributes: maps.Clone(request.Attributes), LinkedAt: now, LastLoginAt: now, Version: 1}
	next := state.Clone()
	next.Version++
	next.Requests[i].Status, next.Requests[i].AccountID, next.Requests[i].CompletedAt = RequestCompleted, accountID, now
	next.Identities = append(next.Identities, identity)
	return next, []audit.Event{event("federation.identity_linked", identity.TenantID, identity.AppID, actor, identity.ID, now, next.Version)}, nil
}

func (m *Machine) SetIdentityStatus(state State, identityID string, status IdentityStatus, actor string) (State, []Effect, []audit.Event, error) {
	i := identityIndex(state, identityID)
	if i < 0 {
		return state, nil, nil, ErrNotFound
	}
	if (status != IdentityActive && status != IdentityDisabled) || state.Identities[i].Status == status {
		return state, nil, nil, ErrInvalid
	}
	next := state.Clone()
	next.Version++
	next.Identities[i].Status = status
	next.Identities[i].Version++
	identity := next.Identities[i]
	var effects []Effect
	if status == IdentityDisabled {
		effects = []Effect{{Type: EffectRevokeSessions, TenantID: identity.TenantID, AppID: identity.AppID, AccountID: identity.AccountID, IdentityID: identity.ID}}
	}
	return next, effects, []audit.Event{event("federation.identity_status_changed", identity.TenantID, identity.AppID, actor, identity.ID, m.now(), next.Version)}, nil
}

// BeginAccountLink evaluates the provider's link policy. Verified-email policy
// may approve a request automatically only when both sides contain the same
// verified address; strict and manual policies always require approval.
func (m *Machine) BeginAccountLink(state State, input BeginLinkInput, actor string) (State, AccountMutationRequest, []audit.Event, error) {
	provider, ok := providerByID(state, input.ProviderID)
	if !ok {
		return state, AccountMutationRequest{}, nil, ErrNotFound
	}
	mapped, err := MapClaimsAt(provider, input.Assertion, m.now())
	if err != nil || input.Assertion.AuthenticatedAt.After(m.now()) {
		return state, AccountMutationRequest{}, nil, ErrLinkInvalid
	}
	input.RequestID, input.IdentityID, input.TargetAccountID = trim(input.RequestID), trim(input.IdentityID), trim(input.TargetAccountID)
	if input.RequestID == "" || input.IdentityID == "" || input.TargetAccountID == "" || !m.now().Before(input.ExpiresAt) || accountMutationIndex(state, input.RequestID) >= 0 {
		return state, AccountMutationRequest{}, nil, ErrLinkInvalid
	}
	if _, found := identityByKey(state, provider.TenantID, provider.AppID, mapped.Issuer, mapped.Subject); found {
		return state, AccountMutationRequest{}, nil, ErrConflict
	}
	status := RequestPending
	if provider.LinkPolicy == LinkVerifiedEmail {
		if !input.Assertion.EmailVerified || mapped.Email == "" || !strings.EqualFold(mapped.Email, trim(input.TargetVerifiedEmail)) {
			return state, AccountMutationRequest{}, nil, ErrLinkInvalid
		}
		status = RequestApproved
	}
	request := AccountMutationRequest{ID: input.RequestID, TenantID: provider.TenantID, ProviderID: provider.ID, IdentityID: input.IdentityID, Issuer: mapped.Issuer, Subject: mapped.Subject, TargetAccountID: input.TargetAccountID, Kind: MutationLink, Status: status, ExpiresAt: input.ExpiresAt, CreatedAt: m.now(), UpdatedAt: m.now(), Version: 1}
	next := state.Clone()
	next.Version++
	next.AccountMutations = append(next.AccountMutations, request)
	return next, request, []audit.Event{event("federation.account_link_requested", request.TenantID, provider.AppID, actor, request.ID, m.now(), next.Version)}, nil
}

// BeginAccountMerge always creates a manual approval request. The actual merge
// is delegated to the host through PrepareAccountMutation.
func (m *Machine) BeginAccountMerge(state State, request AccountMutationRequest, actor string) (State, []audit.Event, error) {
	request.ID, request.TenantID, request.SourceAccountID, request.TargetAccountID = trim(request.ID), trim(request.TenantID), trim(request.SourceAccountID), trim(request.TargetAccountID)
	if request.ID == "" || request.TenantID == "" || request.SourceAccountID == "" || request.TargetAccountID == "" || request.SourceAccountID == request.TargetAccountID || !m.now().Before(request.ExpiresAt) || accountMutationIndex(state, request.ID) >= 0 {
		return state, nil, ErrLinkInvalid
	}
	for _, identity := range state.Identities {
		if (identity.AccountID == request.SourceAccountID || identity.AccountID == request.TargetAccountID) && identity.TenantID != request.TenantID {
			return state, nil, ErrLinkInvalid
		}
	}
	request.Kind = MutationMerge
	request.Status = RequestPending
	request.CreatedAt, request.UpdatedAt, request.Version = m.now(), m.now(), 1
	next := state.Clone()
	next.Version++
	next.AccountMutations = append(next.AccountMutations, request)
	return next, []audit.Event{event("federation.account_merge_requested", request.TenantID, "", actor, request.ID, m.now(), next.Version)}, nil
}

func (m *Machine) DecideAccountMutation(state State, id string, approve bool, actor string) (State, []audit.Event, error) {
	i := accountMutationIndex(state, id)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	request := state.AccountMutations[i]
	if request.Status != RequestPending || !m.now().Before(request.ExpiresAt) {
		return state, nil, ErrLinkInvalid
	}
	next := state.Clone()
	next.Version++
	next.AccountMutations[i].Version++
	next.AccountMutations[i].UpdatedAt = m.now()
	action := "federation.account_mutation_denied"
	next.AccountMutations[i].Status = RequestDenied
	if approve {
		action = "federation.account_mutation_approved"
		next.AccountMutations[i].Status = RequestApproved
	}
	return next, []audit.Event{event(action, request.TenantID, "", actor, request.ID, m.now(), next.Version)}, nil
}

func (m *Machine) PrepareAccountMutation(state State, id, actor string) (State, []Effect, []audit.Event, error) {
	i := accountMutationIndex(state, id)
	if i < 0 {
		return state, nil, nil, ErrNotFound
	}
	request := state.AccountMutations[i]
	if request.Status != RequestApproved || !m.now().Before(request.ExpiresAt) {
		return state, nil, nil, ErrLinkInvalid
	}
	effectType := EffectLinkIdentity
	if request.Kind == MutationMerge {
		effectType = EffectMergeAccounts
	}
	next := state.Clone()
	next.Version++
	next.AccountMutations[i].Status = RequestApplying
	next.AccountMutations[i].UpdatedAt = m.now()
	next.AccountMutations[i].Version++
	effect := Effect{Type: effectType, TenantID: request.TenantID, RequestID: request.ID, IdentityID: request.IdentityID, SourceAccountID: request.SourceAccountID, TargetAccountID: request.TargetAccountID}
	return next, []Effect{effect}, []audit.Event{event("federation.account_mutation_prepared", request.TenantID, "", actor, request.ID, m.now(), next.Version)}, nil
}

func (m *Machine) ConfirmAccountMutation(state State, id string, proof AccountMutationProof, actor string) (State, []Effect, []audit.Event, error) {
	i := accountMutationIndex(state, id)
	if i < 0 {
		return state, nil, nil, ErrNotFound
	}
	request := state.AccountMutations[i]
	if request.Status != RequestApplying || !m.now().Before(request.ExpiresAt) || trim(proof.RequestID) != request.ID || trim(proof.TenantID) != request.TenantID || proof.Kind != request.Kind || trim(proof.SourceAccountID) != request.SourceAccountID || trim(proof.TargetAccountID) != request.TargetAccountID || trim(proof.IdentityID) != request.IdentityID || proof.NewVersion <= proof.PreviousVersion || proof.CompletedAt.Before(request.UpdatedAt) || proof.CompletedAt.After(m.now()) {
		denied := event("federation.account_mutation_confirm", request.TenantID, "", actor, request.ID, m.now(), state.Version)
		denied.Outcome, denied.Code = audit.OutcomeDenied, sdkerr.CodeOf(ErrLinkInvalid)
		return state, nil, []audit.Event{denied}, ErrLinkInvalid
	}
	next := state.Clone()
	next.Version++
	next.AccountMutations[i].Status = RequestCompleted
	next.AccountMutations[i].UpdatedAt = m.now()
	next.AccountMutations[i].Version++
	var effects []Effect
	if request.Kind == MutationLink {
		provider, _ := providerByID(state, request.ProviderID)
		next.Identities = append(next.Identities, FederatedIdentity{ID: request.IdentityID, TenantID: request.TenantID, AppID: provider.AppID, AccountID: request.TargetAccountID, ProviderID: request.ProviderID, Issuer: request.Issuer, Subject: request.Subject, Status: IdentityActive, LinkedAt: m.now(), LastLoginAt: m.now(), Version: 1})
	} else {
		for identityIndex := range next.Identities {
			if next.Identities[identityIndex].TenantID == request.TenantID && next.Identities[identityIndex].AccountID == request.SourceAccountID {
				next.Identities[identityIndex].AccountID = request.TargetAccountID
				next.Identities[identityIndex].Version++
			}
		}
		effects = []Effect{
			{Type: EffectRevokeSessions, TenantID: request.TenantID, RequestID: request.ID, AccountID: request.SourceAccountID},
			{Type: EffectRevokeTokens, TenantID: request.TenantID, RequestID: request.ID, AccountID: request.SourceAccountID},
			{Type: EffectRevokeBindings, TenantID: request.TenantID, RequestID: request.ID, AccountID: request.SourceAccountID},
		}
	}
	return next, effects, []audit.Event{event("federation.account_mutation_completed", request.TenantID, "", actor, request.ID, m.now(), next.Version)}, nil
}

func (m *Machine) ExpireAccountMutation(state State, id, actor string) (State, []audit.Event, error) {
	i := accountMutationIndex(state, id)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	request := state.AccountMutations[i]
	if (request.Status != RequestPending && request.Status != RequestApproved && request.Status != RequestApplying) || m.now().Before(request.ExpiresAt) {
		return state, nil, ErrLinkInvalid
	}
	next := state.Clone()
	next.Version++
	next.AccountMutations[i].Status = RequestExpired
	next.AccountMutations[i].UpdatedAt = m.now()
	next.AccountMutations[i].Version++
	return next, []audit.Event{event("federation.account_mutation_expired", request.TenantID, "", actor, request.ID, m.now(), next.Version)}, nil
}

func normalizeProvider(provider Provider) Provider {
	if provider.LinkPolicy == "" {
		provider.LinkPolicy = LinkStrict
	}
	if provider.OIDC != nil {
		provider.OIDC.ClientID, provider.OIDC.RedirectURI = trim(provider.OIDC.ClientID), trim(provider.OIDC.RedirectURI)
		provider.OIDC.ExpectedAudiences = uniqueStrings(provider.OIDC.ExpectedAudiences)
		provider.OIDC.AllowedAlgorithms = uniqueStrings(provider.OIDC.AllowedAlgorithms)
	}
	if provider.SAML != nil {
		provider.SAML.EntityID, provider.SAML.CallbackID = trim(provider.SAML.EntityID), trim(provider.SAML.CallbackID)
		provider.SAML.Audiences = uniqueStrings(provider.SAML.Audiences)
		provider.SAML.AllowedAlgorithms = uniqueStrings(provider.SAML.AllowedAlgorithms)
	}
	return provider
}

func validProviderTrust(provider Provider) bool {
	if provider.Kind == ProviderOIDC {
		return provider.OIDC != nil && provider.SAML == nil && provider.OIDC.ClientID != "" && len(provider.OIDC.ExpectedAudiences) != 0 && provider.OIDC.RedirectURI != "" && len(provider.OIDC.AllowedAlgorithms) != 0
	}
	return provider.SAML != nil && provider.OIDC == nil && provider.SAML.EntityID != "" && len(provider.SAML.Audiences) != 0 && provider.SAML.CallbackID != "" && len(provider.SAML.AllowedAlgorithms) != 0
}

func validAssertionTrust(provider Provider, assertion ValidatedAssertion, now time.Time) bool {
	if assertion.ProviderID != provider.ID || trim(assertion.Issuer) != provider.Issuer || !assertion.SignatureVerified || !assertion.ReplayVerified || trim(assertion.ReplayID) == "" || trim(assertion.VerificationID) == "" || assertion.AuthenticatedAt.IsZero() || assertion.VerifiedAt.IsZero() || assertion.VerifiedAt.Before(assertion.AuthenticatedAt) {
		return false
	}
	if challenge.ValidateProof(assertion.ChallengeProof, now) != nil || assertion.ChallengeProof.TenantID != provider.TenantID || assertion.ChallengeProof.BindingID != provider.ID || assertion.ChallengeProof.ChallengeID != assertion.ReplayID {
		return false
	}
	if provider.Kind == ProviderOIDC {
		return assertion.ChallengeProof.Purpose == challenge.PurposeOIDCNonce && provider.OIDC != nil && slices.Contains(provider.OIDC.AllowedAlgorithms, trim(assertion.Algorithm)) && intersects(assertion.Audiences, provider.OIDC.ExpectedAudiences) && trim(assertion.Nonce) != ""
	}
	return assertion.ChallengeProof.Purpose == challenge.PurposeSAMLRequest && provider.SAML != nil && slices.Contains(provider.SAML.AllowedAlgorithms, trim(assertion.Algorithm)) && intersects(assertion.Audiences, provider.SAML.Audiences) && trim(assertion.InResponseTo) != ""
}

func validClaimMapping(mapping ClaimMapping) bool {
	reserved := []string{"role", "roles", "permission", "permissions", "scope", "scopes"}
	for local, source := range mapping.Attributes {
		if trim(local) == "" || trim(source) == "" || slices.Contains(reserved, strings.ToLower(trim(local))) {
			return false
		}
	}
	return true
}

func validLinkPolicy(policy LinkPolicy) bool {
	return policy == LinkStrict || policy == LinkVerifiedEmail || policy == LinkManualApproval
}

func intersects(left, right []string) bool {
	for _, value := range left {
		if slices.Contains(right, trim(value)) {
			return true
		}
	}
	return false
}

func uniqueStrings(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = trim(value)
		if value != "" && !slices.Contains(result, value) {
			result = append(result, value)
		}
	}
	return result
}

func accountMutationIndex(state State, id string) int {
	for i := range state.AccountMutations {
		if state.AccountMutations[i].ID == trim(id) {
			return i
		}
	}
	return -1
}

func approvalEffects(request ProvisioningRequest) []Effect {
	if request.Status != RequestApproved {
		return nil
	}
	attrs := maps.Clone(request.Attributes)
	return []Effect{{Type: EffectCreateAccount, TenantID: request.TenantID, AppID: request.AppID, RequestID: request.ID, Attributes: attrs}, {Type: EffectBindIdentity, TenantID: request.TenantID, AppID: request.AppID, RequestID: request.ID, IdentityID: request.IdentityID, BindingID: request.BindingID, Attributes: attrs}}
}
func validKind(v ProviderKind) bool { return v == ProviderOIDC || v == ProviderSAML }
func validMode(v ProvisioningMode) bool {
	return v == ProvisioningDisabled || v == ProvisioningJIT || v == ProvisioningApproval || v == ProvisioningInvite
}
func trim(v string) string { return strings.TrimSpace(v) }
func providerIndex(s State, id string) int {
	for i := range s.Providers {
		if s.Providers[i].ID == trim(id) {
			return i
		}
	}
	return -1
}
func providerByID(s State, id string) (Provider, bool) {
	i := providerIndex(s, id)
	if i < 0 {
		return Provider{}, false
	}
	return s.Providers[i], true
}
func invitationIndex(s State, id string) int {
	for i := range s.Invitations {
		if s.Invitations[i].ID == trim(id) {
			return i
		}
	}
	return -1
}
func requestIndex(s State, id string) int {
	for i := range s.Requests {
		if s.Requests[i].ID == trim(id) {
			return i
		}
	}
	return -1
}
func identityIndex(s State, id string) int {
	for i := range s.Identities {
		if s.Identities[i].ID == trim(id) {
			return i
		}
	}
	return -1
}
func identityByKey(s State, tenantID, appID, issuer, subject string) (FederatedIdentity, bool) {
	for _, v := range s.Identities {
		if v.TenantID == tenantID && v.AppID == appID && v.Issuer == issuer && v.Subject == subject {
			return v, true
		}
	}
	return FederatedIdentity{}, false
}
func event(action, tenantID, appID, actor, resourceID string, at time.Time, version uint64) audit.Event {
	return audit.Event{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryFederation, Action: action, Outcome: audit.OutcomeSuccess, TenantID: tenantID, AppID: appID, Actor: audit.Identity{ID: actor, TenantID: tenantID}, Resource: audit.Resource{Type: "federation", ID: resourceID, TenantID: tenantID, AppID: appID}, At: at, StateVersion: version}
}
