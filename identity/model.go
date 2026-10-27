// Package identity models accounts and external identity bindings as pure state.
package identity

import (
	"maps"
	"strings"
	"time"
)

type AccountStatus string
type BindingStatus string

const (
	AccountActive    AccountStatus = "active"
	AccountSuspended AccountStatus = "suspended"
	AccountDeleted   AccountStatus = "deleted"

	BindingActive    BindingStatus = "active"
	BindingSuspended BindingStatus = "suspended"
)

type Account struct {
	ID          string            `json:"id"`
	TenantID    string            `json:"tenant_id"`
	Status      AccountStatus     `json:"status"`
	AuthVersion int64             `json:"auth_version"`
	Attributes  map[string]string `json:"attributes,omitempty"`
	Version     uint64            `json:"version"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
}

type IdentityBinding struct {
	ID           string            `json:"id"`
	TenantID     string            `json:"tenant_id"`
	AppID        string            `json:"app_id,omitempty"`
	AccountID    string            `json:"account_id"`
	Provider     string            `json:"provider"`
	Identifier   string            `json:"identifier"`
	CredentialID string            `json:"credential_id,omitempty"`
	Status       BindingStatus     `json:"status"`
	Attributes   map[string]string `json:"attributes,omitempty"`
	Version      uint64            `json:"version"`
	CreatedAt    time.Time         `json:"created_at"`
	UpdatedAt    time.Time         `json:"updated_at"`
}

type State struct {
	Version  uint64            `json:"version"`
	Accounts []Account         `json:"accounts,omitempty"`
	Bindings []IdentityBinding `json:"bindings,omitempty"`
}

func (s State) Clone() State {
	out := s
	out.Accounts = make([]Account, len(s.Accounts))
	for index, account := range s.Accounts {
		account.Attributes = maps.Clone(account.Attributes)
		out.Accounts[index] = account
	}
	out.Bindings = make([]IdentityBinding, len(s.Bindings))
	for index, binding := range s.Bindings {
		binding.Attributes = maps.Clone(binding.Attributes)
		out.Bindings[index] = binding
	}
	return out
}

func (s State) Account(tenantID, accountID string) (Account, bool) {
	for _, account := range s.Accounts {
		if account.TenantID == tenantID && account.ID == accountID {
			account.Attributes = maps.Clone(account.Attributes)
			return account, true
		}
	}
	return Account{}, false
}

func (s State) Binding(tenantID, appID, provider, identifier string) (IdentityBinding, bool) {
	return s.BindingWithNormalizer(tenantID, appID, provider, identifier, DefaultIdentifierNormalizer{})
}

func (s State) BindingWithNormalizer(tenantID, appID, provider, identifier string, normalizer IdentifierNormalizer) (IdentityBinding, bool) {
	provider = NormalizeProvider(provider)
	if normalizer == nil {
		normalizer = DefaultIdentifierNormalizer{}
	}
	identifier, err := normalizer.NormalizeIdentifier(provider, identifier)
	if err != nil {
		return IdentityBinding{}, false
	}
	for _, binding := range s.Bindings {
		if binding.TenantID == tenantID && binding.AppID == appID && binding.Provider == provider && binding.Identifier == identifier {
			binding.Attributes = maps.Clone(binding.Attributes)
			return binding, true
		}
	}
	return IdentityBinding{}, false
}

// IdentifierNormalizer keeps external provider subjects case-sensitive while
// allowing local usernames and e-mail addresses to use case folding.
type IdentifierNormalizer interface {
	NormalizeIdentifier(provider, identifier string) (string, error)
}

type DefaultIdentifierNormalizer struct{}

func (DefaultIdentifierNormalizer) NormalizeIdentifier(provider, identifier string) (string, error) {
	identifier = strings.TrimSpace(identifier)
	switch NormalizeProvider(provider) {
	case "local", "password", "email":
		identifier = strings.ToLower(identifier)
	}
	if identifier == "" {
		return "", ErrInvalid
	}
	return identifier, nil
}

func NormalizeProvider(value string) string { return strings.ToLower(strings.TrimSpace(value)) }
