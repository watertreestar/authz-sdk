// Package logout creates deterministic logout effects. It never reads session
// stores, calls an identity provider, or performs persistence.
package logout

import (
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

type Scope string

const (
	ScopeLocal  Scope = "local"
	ScopeTenant Scope = "tenant"
	ScopeGlobal Scope = "global"
)

type EffectType string

const (
	EffectRevokeSession        EffectType = "revoke_session"
	EffectRevokeTenantSessions EffectType = "revoke_tenant_sessions"
	EffectRevokeAllSessions    EffectType = "revoke_all_sessions"
	EffectRevokeTokens         EffectType = "revoke_tokens"
	EffectBrokerLogout         EffectType = "broker_logout"
	EffectIDPBackChannelLogout EffectType = "idp_backchannel_logout"
)

type ProviderCapability struct {
	ProviderID          string `json:"provider_id"`
	BrokerSessionID     string `json:"broker_session_id,omitempty"`
	SupportsBackChannel bool   `json:"supports_back_channel"`
}
type Request struct {
	Scope     Scope              `json:"scope"`
	TenantID  string             `json:"tenant_id"`
	AppID     string             `json:"app_id,omitempty"`
	AccountID string             `json:"account_id"`
	SessionID string             `json:"session_id,omitempty"`
	Provider  ProviderCapability `json:"provider,omitempty"`
}
type Effect struct {
	Type            EffectType `json:"type"`
	TenantID        string     `json:"tenant_id,omitempty"`
	AppID           string     `json:"app_id,omitempty"`
	AccountID       string     `json:"account_id"`
	SessionID       string     `json:"session_id,omitempty"`
	ProviderID      string     `json:"provider_id,omitempty"`
	BrokerSessionID string     `json:"broker_session_id,omitempty"`
}
type Result struct {
	Effects       []Effect      `json:"effects"`
	Complete      bool          `json:"complete"`
	PartialReason string        `json:"partial_reason,omitempty"`
	AuditEvents   []audit.Event `json:"audit_events"`
}

var ErrInvalid = sdkerr.New(sdkerr.CodeLogoutInvalid, sdkerr.ClassInvalidArgument, "invalid logout request")

type Planner struct{ now func() time.Time }
type Option func(*Planner)

func WithClock(c func() time.Time) Option {
	return func(p *Planner) {
		if c != nil {
			p.now = c
		}
	}
}
func NewPlanner(options ...Option) *Planner {
	p := &Planner{now: time.Now}
	for _, o := range options {
		if o != nil {
			o(p)
		}
	}
	return p
}
func (p *Planner) Plan(r Request, actor string) (Result, error) {
	r.TenantID, r.AppID, r.AccountID, r.SessionID = strings.TrimSpace(r.TenantID), strings.TrimSpace(r.AppID), strings.TrimSpace(r.AccountID), strings.TrimSpace(r.SessionID)
	if r.TenantID == "" || r.AccountID == "" {
		return Result{}, ErrInvalid
	}
	result := Result{Complete: true}
	switch r.Scope {
	case ScopeLocal:
		if r.AppID == "" || r.SessionID == "" {
			return Result{}, ErrInvalid
		}
		result.Effects = []Effect{{Type: EffectRevokeSession, TenantID: r.TenantID, AppID: r.AppID, AccountID: r.AccountID, SessionID: r.SessionID}, {Type: EffectRevokeTokens, TenantID: r.TenantID, AppID: r.AppID, AccountID: r.AccountID, SessionID: r.SessionID}}
	case ScopeTenant:
		result.Effects = []Effect{{Type: EffectRevokeTenantSessions, TenantID: r.TenantID, AccountID: r.AccountID}, {Type: EffectRevokeTokens, TenantID: r.TenantID, AccountID: r.AccountID}}
	case ScopeGlobal:
		result.Effects = []Effect{{Type: EffectRevokeAllSessions, TenantID: r.TenantID, AccountID: r.AccountID}, {Type: EffectRevokeTokens, TenantID: r.TenantID, AccountID: r.AccountID}}
		if strings.TrimSpace(r.Provider.BrokerSessionID) != "" {
			result.Effects = append(result.Effects, Effect{Type: EffectBrokerLogout, AccountID: r.AccountID, ProviderID: r.Provider.ProviderID, BrokerSessionID: r.Provider.BrokerSessionID})
		}
		if strings.TrimSpace(r.Provider.ProviderID) != "" {
			if r.Provider.SupportsBackChannel {
				result.Effects = append(result.Effects, Effect{Type: EffectIDPBackChannelLogout, AccountID: r.AccountID, ProviderID: r.Provider.ProviderID})
			} else {
				result.Complete = false
				result.PartialReason = "identity_provider_back_channel_logout_unsupported"
			}
		}
	default:
		return Result{}, ErrInvalid
	}
	result.AuditEvents = []audit.Event{{SchemaVersion: audit.SchemaVersion, Category: audit.CategorySession, Action: "session.logout_planned", Outcome: audit.OutcomeSuccess, TenantID: r.TenantID, AppID: r.AppID, Actor: audit.Identity{ID: actor, TenantID: r.TenantID}, Subject: audit.Identity{Type: "user", ID: r.AccountID, TenantID: r.TenantID}, SessionID: r.SessionID, At: p.now(), Details: map[string]string{"scope": string(r.Scope), "complete": boolString(result.Complete)}}}
	return result, nil
}
func boolString(v bool) string {
	if v {
		return "true"
	}
	return "false"
}
