// Package replay defines the persistence-neutral atomic reservation boundary
// used to prevent one-time credentials and challenges from being reused.
package replay

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

const (
	NamespacePrivateKeyJWT = "private_key_jwt"
	NamespaceHMACNonce     = "hmac_nonce"
	NamespaceOAuthState    = "oauth_state"
	NamespaceOIDCNonce     = "oidc_nonce"
	NamespaceSAMLRequest   = "saml_request"
	NamespaceWebAuthn      = "webauthn_challenge"
	NamespaceOneTimeCode   = "one_time_code"
)

var ErrInvalidReservation = sdkerr.New(sdkerr.CodeReplayInvalid, sdkerr.ClassInvalidArgument, "invalid replay reservation")

// Protector must atomically check and reserve (namespace, key) until expiresAt.
// reserved=false means the key is already live. Any error leaves the state
// unknown and consumers must fail closed. Implementations must be shared by all
// nodes that accept the same credential; this SDK intentionally provides no
// production storage implementation.
type Protector interface {
	Reserve(ctx context.Context, namespace, key string, expiresAt time.Time) (reserved bool, err error)
}

type ProtectorFunc func(context.Context, string, string, time.Time) (bool, error)

func (f ProtectorFunc) Reserve(ctx context.Context, namespace, key string, expiresAt time.Time) (bool, error) {
	return f(ctx, namespace, key, expiresAt)
}

func ValidateReservation(namespace, key string, expiresAt time.Time) error {
	if strings.TrimSpace(namespace) == "" || strings.TrimSpace(key) == "" || expiresAt.IsZero() {
		return ErrInvalidReservation
	}
	return nil
}

// Key creates a stable, delimiter-safe, non-secret key from scoped identifiers.
// It is suitable for combining tenant/client/key IDs with a nonce or JTI.
func Key(parts ...string) (string, error) {
	if len(parts) == 0 {
		return "", ErrInvalidReservation
	}
	hash := sha256.New()
	var size [8]byte
	for _, part := range parts {
		if strings.TrimSpace(part) == "" {
			return "", ErrInvalidReservation
		}
		binary.BigEndian.PutUint64(size[:], uint64(len(part)))
		_, _ = hash.Write(size[:])
		_, _ = hash.Write([]byte(part))
	}
	return base64.RawURLEncoding.EncodeToString(hash.Sum(nil)), nil
}
