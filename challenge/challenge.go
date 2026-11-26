// Package challenge defines storage-neutral, one-time challenge consumption.
// The host owns challenge creation and persistence; the SDK only validates a
// ticket and atomically reserves its scoped identifier through replay.Protector.
package challenge

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/replay"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

const SchemaVersion uint32 = 1

type Purpose string

const (
	PurposeOAuthState  Purpose = "oauth_state"
	PurposeOIDCNonce   Purpose = "oidc_nonce"
	PurposeSAMLRequest Purpose = "saml_request"
	PurposeWebAuthn    Purpose = "webauthn_challenge"
	PurposeOneTimeCode Purpose = "one_time_code"
)

var (
	ErrInvalid     = sdkerr.New(sdkerr.CodeChallengeInvalid, sdkerr.ClassInvalidArgument, "invalid one-time challenge")
	ErrReplay      = sdkerr.New(sdkerr.CodeChallengeReplay, sdkerr.ClassUnauthenticated, "one-time challenge already consumed")
	ErrUnavailable = sdkerr.New(sdkerr.CodeChallengeUnavailable, sdkerr.ClassUnavailable, "one-time challenge protection unavailable")
)

// Ticket contains only identifiers and lifetime metadata. It never contains
// an OTP, assertion, WebAuthn response, OAuth state value, or other secret.
// BindingID is the client, app, ceremony, or session identifier to which the
// host bound the challenge when it was created.
type Ticket struct {
	Purpose     Purpose   `json:"purpose"`
	TenantID    string    `json:"tenant_id"`
	BindingID   string    `json:"binding_id"`
	ChallengeID string    `json:"challenge_id"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// Proof is the non-secret result of one successful atomic consumption.
type Proof struct {
	SchemaVersion uint32    `json:"schema_version"`
	Purpose       Purpose   `json:"purpose"`
	TenantID      string    `json:"tenant_id"`
	BindingID     string    `json:"binding_id"`
	ChallengeID   string    `json:"challenge_id"`
	ExpiresAt     time.Time `json:"expires_at"`
	ConsumedAt    time.Time `json:"consumed_at"`
}

type Consumer interface {
	ConsumeChallenge(context.Context, Ticket) (Proof, error)
}

type ConsumerFunc func(context.Context, Ticket) (Proof, error)

func (f ConsumerFunc) ConsumeChallenge(ctx context.Context, ticket Ticket) (Proof, error) {
	return f(ctx, ticket)
}

type ReplayConsumer struct {
	protector replay.Protector
	now       func() time.Time
}

func NewReplayConsumer(protector replay.Protector, now func() time.Time) (*ReplayConsumer, error) {
	if protector == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	if now == nil {
		now = time.Now
	}
	return &ReplayConsumer{protector: protector, now: now}, nil
}

func (c *ReplayConsumer) ConsumeChallenge(ctx context.Context, ticket Ticket) (Proof, error) {
	now := c.now().UTC()
	if err := ValidateTicket(ticket, now); err != nil {
		return Proof{}, err
	}
	key, err := replay.Key(ticket.TenantID, ticket.BindingID, ticket.ChallengeID)
	if err != nil {
		return Proof{}, ErrInvalid
	}
	reserved, err := c.protector.Reserve(ctx, namespace(ticket.Purpose), key, ticket.ExpiresAt.UTC())
	if err != nil {
		return Proof{}, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if !reserved {
		return Proof{}, ErrReplay
	}
	return Proof{SchemaVersion: SchemaVersion, Purpose: ticket.Purpose, TenantID: ticket.TenantID, BindingID: ticket.BindingID, ChallengeID: ticket.ChallengeID, ExpiresAt: ticket.ExpiresAt.UTC(), ConsumedAt: now}, nil
}

func ValidateTicket(ticket Ticket, now time.Time) error {
	if !validPurpose(ticket.Purpose) || !validID(ticket.TenantID) || !validID(ticket.BindingID) || !validID(ticket.ChallengeID) || ticket.ExpiresAt.IsZero() || now.IsZero() || !now.UTC().Before(ticket.ExpiresAt.UTC()) {
		return ErrInvalid
	}
	return nil
}

// ValidateProof checks a proof at the point it crosses a host/SDK boundary.
// A proof may be used only while its original challenge is live.
func ValidateProof(proof Proof, now time.Time) error {
	if proof.SchemaVersion != SchemaVersion || !validPurpose(proof.Purpose) || !validID(proof.TenantID) || !validID(proof.BindingID) || !validID(proof.ChallengeID) || proof.ExpiresAt.IsZero() || proof.ConsumedAt.IsZero() || now.IsZero() {
		return ErrInvalid
	}
	now = now.UTC()
	consumedAt, expiresAt := proof.ConsumedAt.UTC(), proof.ExpiresAt.UTC()
	if consumedAt.After(now) || !consumedAt.Before(expiresAt) || !now.Before(expiresAt) {
		return ErrInvalid
	}
	return nil
}

func namespace(purpose Purpose) string { return string(purpose) }

func validPurpose(value Purpose) bool {
	switch value {
	case PurposeOAuthState, PurposeOIDCNonce, PurposeSAMLRequest, PurposeWebAuthn, PurposeOneTimeCode:
		return true
	default:
		return false
	}
}

func validID(value string) bool {
	trimmed := strings.TrimSpace(value)
	return value == trimmed && value != "" && len(value) <= 256 && !strings.ContainsAny(value, "\x00\r\n")
}
