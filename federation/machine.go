package federation

import (
	"fmt"
	"maps"
	"sort"
	"strings"
	"time"

	"authz-sdk/audit"
	"authz-sdk/sdkerr"
)

var (
	ErrInvalid  = sdkerr.New(sdkerr.CodeFederationInvalid, sdkerr.ClassInvalidArgument, "invalid federation state")
	ErrNotFound = sdkerr.New(sdkerr.CodeFederationNotFound, sdkerr.ClassNotFound, "federation aggregate not found")
	ErrConflict = sdkerr.New(sdkerr.CodeFederationConflict, sdkerr.ClassConflict, "federation aggregate conflict")
	ErrDenied   = sdkerr.New(sdkerr.CodeProvisioningDenied, sdkerr.ClassPermissionDenied, "account provisioning denied")
	ErrExpired  = sdkerr.New(sdkerr.CodeProvisioningExpired, sdkerr.ClassFailedPrecondition, "account provisioning expired")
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
	if provider.ID == "" || provider.TenantID == "" || provider.Issuer == "" || provider.ClaimMapping.Subject == "" || !validKind(provider.Kind) || !validMode(provider.ProvisioningMode) {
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
	if !provider.Enabled || assertion.ProviderID != provider.ID || trim(assertion.Issuer) != provider.Issuer {
		return MappedIdentity{}, ErrDenied
	}
	get := func(name string) string {
		values := assertion.Claims[trim(name)]
		if len(values) == 0 {
			return ""
		}
		return trim(values[0])
	}
	subject := get(provider.ClaimMapping.Subject)
	if subject == "" {
		return MappedIdentity{}, fmt.Errorf("%w: subject claim is missing", ErrInvalid)
	}
	mapped := MappedIdentity{Issuer: provider.Issuer, Subject: subject, Email: get(provider.ClaimMapping.Email), Phone: get(provider.ClaimMapping.Phone), DisplayName: get(provider.ClaimMapping.DisplayName), Attributes: map[string]string{}}
	for local, source := range provider.ClaimMapping.Attributes {
		if value := get(source); value != "" {
			mapped.Attributes[trim(local)] = value
		}
	}
	if len(mapped.Attributes) == 0 {
		mapped.Attributes = nil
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
	mapped, err := MapClaims(provider, input.Assertion)
	if err != nil {
		return state, ProvisioningRequest{}, nil, nil, err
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
	return audit.Event{Category: audit.CategoryFederation, Action: action, Outcome: audit.OutcomeSuccess, TenantID: tenantID, AppID: appID, Actor: audit.Identity{ID: actor, TenantID: tenantID}, Resource: audit.Resource{Type: "federation", ID: resourceID, TenantID: tenantID, AppID: appID}, At: at, StateVersion: version}
}
