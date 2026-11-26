package identity

import (
	"sort"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

var (
	ErrInvalid         = sdkerr.New(sdkerr.CodeIdentityInvalid, sdkerr.ClassInvalidArgument, "invalid identity state transition")
	ErrAccountNotFound = sdkerr.New(sdkerr.CodeIdentityAccountNotFound, sdkerr.ClassNotFound, "account not found")
	ErrBindingNotFound = sdkerr.New(sdkerr.CodeIdentityBindingNotFound, sdkerr.ClassNotFound, "identity binding not found")
	ErrConflict        = sdkerr.New(sdkerr.CodeIdentityConflict, sdkerr.ClassConflict, "identity conflict")
	ErrDisabled        = sdkerr.New(sdkerr.CodeIdentityDisabled, sdkerr.ClassFailedPrecondition, "identity is disabled")
)

type Machine struct {
	now        func() time.Time
	normalizer IdentifierNormalizer
}
type Option func(*Machine)

func WithClock(now func() time.Time) Option {
	return func(machine *Machine) {
		if now != nil {
			machine.now = now
		}
	}
}

func WithIdentifierNormalizer(normalizer IdentifierNormalizer) Option {
	return func(machine *Machine) {
		if normalizer != nil {
			machine.normalizer = normalizer
		}
	}
}

func NewMachine(options ...Option) *Machine {
	machine := &Machine{now: time.Now, normalizer: DefaultIdentifierNormalizer{}}
	for _, option := range options {
		if option != nil {
			option(machine)
		}
	}
	return machine
}

func (m *Machine) CreateAccount(state State, account Account, actor string) (State, []audit.Event, error) {
	now := m.now()
	account.ID = strings.TrimSpace(account.ID)
	account.TenantID = strings.TrimSpace(account.TenantID)
	if account.ID == "" || account.TenantID == "" || (account.Status != "" && account.Status != AccountActive) {
		return state, nil, ErrInvalid
	}
	if _, exists := state.Account(account.TenantID, account.ID); exists {
		return state, nil, ErrConflict
	}
	account.Status = AccountActive
	account.Version = 1
	account.CreatedAt = now
	account.UpdatedAt = now
	next := state.Clone()
	next.Version++
	next.Accounts = append(next.Accounts, account)
	sort.Slice(next.Accounts, func(i, j int) bool {
		return next.Accounts[i].TenantID+"\x00"+next.Accounts[i].ID < next.Accounts[j].TenantID+"\x00"+next.Accounts[j].ID
	})
	return next, []audit.Event{identityEvent("account.created", account.TenantID, actor, account.ID, "", now, next.Version)}, nil
}

func (m *Machine) SetAccountStatus(state State, tenantID, accountID string, status AccountStatus, actor string) (State, []audit.Event, error) {
	if status != AccountActive && status != AccountSuspended && status != AccountDeleted {
		return state, nil, ErrInvalid
	}
	index := accountIndex(state, tenantID, accountID)
	if index < 0 {
		return state, nil, ErrAccountNotFound
	}
	if state.Accounts[index].Status == AccountDeleted || state.Accounts[index].Status == status {
		return state, nil, ErrInvalid
	}
	now := m.now()
	next := state.Clone()
	next.Version++
	next.Accounts[index].Status = status
	next.Accounts[index].Version++
	next.Accounts[index].UpdatedAt = now
	if status != AccountActive {
		next.Accounts[index].AuthVersion++
	}
	return next, []audit.Event{identityEvent("account.status_changed", tenantID, actor, accountID, "", now, next.Version)}, nil
}

func (m *Machine) BumpAuthVersion(state State, tenantID, accountID, actor string) (State, []audit.Event, error) {
	index := accountIndex(state, tenantID, accountID)
	if index < 0 {
		return state, nil, ErrAccountNotFound
	}
	now := m.now()
	next := state.Clone()
	next.Version++
	next.Accounts[index].AuthVersion++
	next.Accounts[index].Version++
	next.Accounts[index].UpdatedAt = now
	return next, []audit.Event{identityEvent("account.auth_version_changed", tenantID, actor, accountID, "", now, next.Version)}, nil
}

func (m *Machine) Bind(state State, binding IdentityBinding, actor string) (State, []audit.Event, error) {
	now := m.now()
	binding.ID = strings.TrimSpace(binding.ID)
	binding.TenantID = strings.TrimSpace(binding.TenantID)
	binding.AppID = strings.TrimSpace(binding.AppID)
	binding.AccountID = strings.TrimSpace(binding.AccountID)
	binding.Provider = NormalizeProvider(binding.Provider)
	identifier, err := m.normalizer.NormalizeIdentifier(binding.Provider, binding.Identifier)
	if err != nil {
		return state, nil, ErrInvalid
	}
	binding.Identifier = identifier
	binding.CredentialID = strings.TrimSpace(binding.CredentialID)
	if binding.ID == "" || binding.TenantID == "" || binding.AccountID == "" || binding.Provider == "" || binding.Identifier == "" || (binding.Status != "" && binding.Status != BindingActive) {
		return state, nil, ErrInvalid
	}
	account, exists := state.Account(binding.TenantID, binding.AccountID)
	if !exists {
		return state, nil, ErrAccountNotFound
	}
	if account.Status != AccountActive {
		return state, nil, ErrDisabled
	}
	for _, existing := range state.Bindings {
		if existing.ID == binding.ID || (existing.TenantID == binding.TenantID && existing.AppID == binding.AppID && existing.Provider == binding.Provider && existing.Identifier == binding.Identifier) {
			return state, nil, ErrConflict
		}
	}
	binding.Status = BindingActive
	binding.Version = 1
	binding.CreatedAt = now
	binding.UpdatedAt = now
	next := state.Clone()
	next.Version++
	next.Bindings = append(next.Bindings, binding)
	sort.Slice(next.Bindings, func(i, j int) bool { return next.Bindings[i].ID < next.Bindings[j].ID })
	return next, []audit.Event{identityEvent("identity.bound", binding.TenantID, actor, binding.AccountID, binding.ID, now, next.Version)}, nil
}

func (m *Machine) SetBindingStatus(state State, bindingID string, status BindingStatus, actor string) (State, []audit.Event, error) {
	next, events, _, err := m.SetBindingStatusWithEffects(state, bindingID, status, actor)
	return next, events, err
}

type EffectType string

const (
	EffectRevokeBindingSessions    EffectType = "revoke_binding_sessions"
	EffectRevokeBindingCredentials EffectType = "revoke_binding_credentials"
)

type Effect struct {
	Type      EffectType `json:"type"`
	TenantID  string     `json:"tenant_id"`
	AccountID string     `json:"account_id"`
	BindingID string     `json:"binding_id"`
}

func (m *Machine) SetBindingStatusWithEffects(state State, bindingID string, status BindingStatus, actor string) (State, []audit.Event, []Effect, error) {
	if status != BindingActive && status != BindingSuspended {
		return state, nil, nil, ErrInvalid
	}
	index := bindingIndex(state, bindingID)
	if index < 0 {
		return state, nil, nil, ErrBindingNotFound
	}
	if state.Bindings[index].Status == status {
		return state, nil, nil, ErrInvalid
	}
	now := m.now()
	next := state.Clone()
	next.Version++
	next.Bindings[index].Status = status
	next.Bindings[index].Version++
	next.Bindings[index].UpdatedAt = now
	binding := next.Bindings[index]
	account := accountIndex(next, binding.TenantID, binding.AccountID)
	if account >= 0 {
		next.Accounts[account].AuthVersion++
		next.Accounts[account].Version++
		next.Accounts[account].UpdatedAt = now
	}
	effects := bindingSecurityEffects(binding)
	return next, []audit.Event{identityEvent("identity.status_changed", binding.TenantID, actor, binding.AccountID, binding.ID, now, next.Version)}, effects, nil
}

func (m *Machine) Unbind(state State, bindingID, actor string) (State, []audit.Event, error) {
	next, events, _, err := m.UnbindWithEffects(state, bindingID, actor)
	return next, events, err
}

func (m *Machine) UnbindWithEffects(state State, bindingID, actor string) (State, []audit.Event, []Effect, error) {
	index := bindingIndex(state, bindingID)
	if index < 0 {
		return state, nil, nil, ErrBindingNotFound
	}
	now := m.now()
	binding := state.Bindings[index]
	next := state.Clone()
	next.Version++
	next.Bindings = append(next.Bindings[:index], next.Bindings[index+1:]...)
	account := accountIndex(next, binding.TenantID, binding.AccountID)
	if account >= 0 {
		next.Accounts[account].AuthVersion++
		next.Accounts[account].Version++
		next.Accounts[account].UpdatedAt = now
	}
	return next, []audit.Event{identityEvent("identity.unbound", binding.TenantID, actor, binding.AccountID, binding.ID, now, next.Version)}, bindingSecurityEffects(binding), nil
}

func NormalizeIdentifier(value string) string { return strings.ToLower(strings.TrimSpace(value)) }

func bindingSecurityEffects(binding IdentityBinding) []Effect {
	return []Effect{
		{Type: EffectRevokeBindingSessions, TenantID: binding.TenantID, AccountID: binding.AccountID, BindingID: binding.ID},
		{Type: EffectRevokeBindingCredentials, TenantID: binding.TenantID, AccountID: binding.AccountID, BindingID: binding.ID},
	}
}

func accountIndex(state State, tenantID, accountID string) int {
	for index := range state.Accounts {
		if state.Accounts[index].TenantID == tenantID && state.Accounts[index].ID == accountID {
			return index
		}
	}
	return -1
}

func bindingIndex(state State, id string) int {
	for index := range state.Bindings {
		if state.Bindings[index].ID == id {
			return index
		}
	}
	return -1
}

func identityEvent(action, tenantID, actor, accountID, bindingID string, at time.Time, version uint64) audit.Event {
	return audit.Event{
		SchemaVersion: audit.SchemaVersion,
		Category:      audit.CategoryIdentity, Action: action, Outcome: audit.OutcomeSuccess,
		TenantID: tenantID, Actor: audit.Identity{ID: actor, TenantID: tenantID},
		Subject:      audit.Identity{Type: "user", ID: accountID, TenantID: tenantID},
		Resource:     audit.Resource{Type: "identity_binding", ID: bindingID, TenantID: tenantID},
		StateVersion: version, At: at,
	}
}
