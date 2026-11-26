// Package loginflow defines the cross-aggregate atomic submission boundary for
// user-login lifecycle commands. The host owns transactions, persistence and
// transport. A sequence of independent repository CAS calls does not satisfy
// Committer. Command planners are added separately from these base contracts.
package loginflow

import (
	"context"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/authn/session"
	"github.com/watertreestar/authz-sdk/credential/refresh"
	"github.com/watertreestar/authz-sdk/oauthflow"
	"github.com/watertreestar/authz-sdk/oidc"
)

// Changes contains complete, already-computed candidate snapshots. Nil means
// unchanged, never delete. Guard versions refer to the host's authoritative
// aggregate keys (which need not correspond to one physical SQL row).
// Neither this type nor Plan may contain response bearer/refresh plaintext.
type Changes struct {
	Sessions        *session.State
	Refresh         *refresh.State
	Tokens          *oidc.TokenState
	OAuth           *oauthflow.State
	SessionRoots    []loginstate.SessionRoot
	FamilyRoots     []loginstate.FamilyRoot
	AdmissionGroups []AdmissionGroupState
	LoginProofs     []LoginProof
	AccountSecurity *AccountSecurityChange
}

func (c Changes) Clone() Changes {
	out := c
	if c.AccountSecurity != nil {
		value := *c.AccountSecurity
		out.AccountSecurity = &value
	}
	if c.Sessions != nil {
		v := c.Sessions.Clone()
		out.Sessions = &v
	}
	if c.Refresh != nil {
		v := c.Refresh.Clone()
		out.Refresh = &v
	}
	if c.Tokens != nil {
		v := c.Tokens.Clone()
		out.Tokens = &v
	}
	if c.OAuth != nil {
		v := c.OAuth.Clone()
		out.OAuth = &v
	}
	out.SessionRoots = append([]loginstate.SessionRoot(nil), c.SessionRoots...)
	out.FamilyRoots = append([]loginstate.FamilyRoot(nil), c.FamilyRoots...)
	out.AdmissionGroups = append([]AdmissionGroupState(nil), c.AdmissionGroups...)
	out.LoginProofs = cloneProofs(c.LoginProofs)
	return out
}

// OutboxEvent describes a non-secret notification. It is not a permission to
// defer safety-critical state writes. ID is stable across delivery retries.
type OutboxEvent struct {
	ID          string
	OperationID string
	Scope       loginstate.Scope
	SessionID   string
	Kind        string
}

// Plan is a candidate, not a committed result or an authentication proof.
// Metadata validation alone does not establish valid changes; command-specific
// validation and atomic host guard evaluation are mandatory. Never expose Plan
// as a client-writable HTTP request model.
type Plan struct {
	Metadata     loginstate.PlanMetadata
	Changes      Changes
	AuditEvents  []audit.Event
	OutboxEvents []OutboxEvent
	Revocation   *RevocationIntent
	Touch        *TouchIntent
}

func (p Plan) Clone() Plan {
	if p.Touch != nil {
		value := *p.Touch
		p.Touch = &value
	}
	if p.Revocation != nil {
		value := *p.Revocation
		p.Revocation = &value
	}
	p.Metadata = p.Metadata.Clone()
	p.Changes = p.Changes.Clone()
	p.AuditEvents = audit.Clone(p.AuditEvents)
	p.OutboxEvents = append([]OutboxEvent(nil), p.OutboxEvents...)
	return p
}

// Committer MUST atomically compare every version/absence guard, recheck read
// conditions at commit time, and save all changes, audit/outbox and operation
// outcome. No candidate secrets may be returned on error, conflict or unknown
// outcome. A successful network call alone does not authorize publication:
// validate its receipt with CommitReceipt.CheckPublication against the digest
// of the full finalized plan. The digest algorithm is supplied by the command
// finalizer, not chosen from an untrusted client request.
//
// OperationID+scope+fingerprint is checked in the same transaction. Repeating a
// committed operation returns Replayed=true without reapplying mutations.
// Timeouts with ambiguous commit outcome return ErrCommitUnknown. The host
// exposes OperationReader to reconcile them; it does not persist token values.
type Committer interface {
	CommitLifecycle(context.Context, Plan) (loginstate.CommitReceipt, error)
}
