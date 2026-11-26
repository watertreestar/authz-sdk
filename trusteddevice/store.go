package trusteddevice

import (
	"context"
	"reflect"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/safewindow"
	"github.com/watertreestar/authz-sdk/ticket"
	"github.com/watertreestar/authz-sdk/transition"
)

type Query struct {
	Owner                          Owner
	TokenID, ProofID, CredentialID string
}
type ListQuery struct {
	Owner           Owner
	TokenID, Cursor string
	Limit           int
}
type Page struct {
	Snapshot   Snapshot
	Devices    []Record
	NextCursor string
}

// Store must load coherent authoritative facts. Commit locks and compares all
// Before facts, calls Validate with actual commit time, atomically consumes the
// proof, inserts/revokes the device and writes audit/outbox plus receipt. Insert
// must assert the generated credential ID is absent; never reset tombstones.
// List must load Login/Policy/Security and only this owner's devices together.
type Store interface {
	Load(context.Context, Query) (Snapshot, error)
	List(context.Context, ListQuery) (Page, error)
	Commit(context.Context, Plan) (transition.CommitReceipt, error)
}
type Plan struct {
	OperationID, Action string
	Before, After       Snapshot
	Access              loginstate.Access
	CreatedAt, NotAfter time.Time
	Events              []audit.Event
}

func (p Plan) Digest() (string, error) { return transition.Fingerprint(p) }
func (p Plan) Validate(current Snapshot, now time.Time) error {
	if !ticket.ValidID(p.OperationID) || p.CreatedAt.IsZero() || now.Before(p.CreatedAt) || !now.Before(p.NotAfter) || !reflect.DeepEqual(current, p.Before) {
		return ErrConflict
	}
	if _, err := validateLogin(current, p.Access, now); err != nil {
		return err
	}
	want := current.Clone()
	switch p.Action {
	case "device.enrolled":
		if current.Device != nil || current.Proof == nil || p.After.Device == nil || p.After.Device.Validate() != nil {
			return ErrInvalid
		}
		tr, err := verifyEnrollment(current, p.Access, now)
		if err != nil {
			return err
		}
		r := *p.After.Device
		owner, _ := OwnerOf(p.Access.Binding)
		digest, _ := transition.Fingerprint(current.Policy)
		if r.Owner() != owner || r.Credential.Binding != binding(owner, r.DeviceID) || r.Credential.Version != 1 || r.Credential.Status != ticket.Active || !r.Credential.IssuedAt.Equal(p.CreatedAt) || !r.Credential.ChangedAt.Equal(p.CreatedAt) || !now.Before(r.Credential.ExpiresAt) || r.Credential.ExpiresAt.After(tr.State.Windows[0].AuthenticatedAt.Add(current.Policy.TTL)) || r.ProofID != current.Proof.ID || r.PolicyDigest != digest || r.AuthVersion != current.Security.AuthVersion || r.ClientPolicyVersion != current.Security.ClientPolicyVersion {
			return ErrInvalid
		}
		want.Proof = tr.Proof
		want.Device = p.After.Device
	case "device.revoked":
		if current.Device == nil || current.Device.Validate() != nil {
			return ErrInvalid
		}
		owner, _ := OwnerOf(p.Access.Binding)
		if current.Device.Owner() != owner {
			return ErrDenied
		}
		r, err := ticket.Revoke(current.Device.Credential, p.CreatedAt)
		if err != nil {
			return err
		}
		want.Device.Credential = r
	default:
		return ErrInvalid
	}
	if !reflect.DeepEqual(want, p.After) || len(p.Events) != 1 || !p.Events[0].Valid() || p.Events[0].EventID != p.OperationID || p.Events[0].Action != p.Action {
		return ErrInvalid
	}
	return nil
}
func verifyEnrollment(s Snapshot, a loginstate.Access, now time.Time) (safewindow.Transition, error) {
	if _, err := validateLogin(s, a, now); err != nil {
		return safewindow.Transition{}, err
	}
	if s.Proof == nil || !s.Policy.Enabled {
		return safewindow.Transition{}, ErrDenied
	}
	// Reuse the established strict evidence/freshness rules. No safe window is
	// persisted or opened: only its consumed proof is part of our transaction.
	return safewindow.OpenSafe(safewindow.Snapshot{State: safewindow.State{Binding: a.Binding}, Policy: s.Policy.proofPolicy(), Login: *s.Login}, a, *s.Proof, now)
}
func makePlan(before, after Snapshot, a loginstate.Access, action string, now, deadline time.Time) (Plan, error) {
	id, err := ticket.RandomID()
	if err != nil {
		return Plan{}, err
	}
	r := after.Device
	b := a.Binding
	e := audit.Event{SchemaVersion: audit.SchemaVersion, EventID: id, Category: audit.CategoryCredential, Action: action, Outcome: audit.OutcomeSuccess, TenantID: b.TenantID, AppID: b.AppID, Subject: audit.Identity{Type: "user", ID: b.SubjectID, TenantID: b.TenantID}, SessionID: b.SessionID, CredentialID: r.Credential.ID, StateVersion: r.Credential.Version, At: now, Details: map[string]string{"device_id": r.DeviceID}}
	return Plan{OperationID: id, Action: action, Before: before.Clone(), After: after.Clone(), Access: a.Clone(), CreatedAt: now, NotAfter: deadline, Events: []audit.Event{e}}, nil
}
